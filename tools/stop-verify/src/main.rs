//! tactiq-stop-verify: is the agent on this device stopped, now, and who says
//! so. Runs on the verifier's machine, offline.
//!
//!   nonce   print a fresh 32-byte challenge, hex, from the OS
//!   check   check a receipt from `tactiq-stop status <nonce>` (or a 403 body)
//!   interval  check that a stop held from one status receipt to a later one
//!
//! The round trip on an air-gapped site: `nonce` here, the hex carried to the
//! device, `tactiq-stop status <hex> > receipt` there, the receipt carried
//! back, `check` here. The nonce is the verifier's: a receipt that answers it
//! was made after it was chosen.
//!
//! What `check` is given, and where it should come from:
//!
//!   --ak FILE        the AK as `TPM2B_PUBLIC`: `tactiq-registrar verify
//!                    --emit-ak` from the device's registration record. Taken
//!                    from the device itself it proves only that the receipt
//!                    and the file came from the same key.
//!   --device ID      the device asked.
//!   --pcr-ref FILE   the reference of the build the verifier accepts
//!                    (`tactiq-pcr-reference/1` or `/2`, mk-pcr-reference.py);
//!                    `--slot` when PCR 1 differs per slot.
//!   --nonce HEX      the challenge sent; `--no-nonce` for a 403 body, which
//!                    proves what the service said but not when.
//!
//! `interval FIRST SECOND` takes the same `--ak`, `--device`, `--pcr-ref` and
//! `--slot`, and the two challenges as `--nonce-first` and `--nonce-second`.
//! Ask the second only after the first receipt is back: then the second
//! answer was made after the first was checked, whatever the device claims.
//!
//! Exit status of `check`: 0 only for a stop on the TPM's word (odd counter)
//! in an answer to the verifier's nonce. 3: stopped on the stop service's word
//! (even counter, no valid operator release found), answering the nonce: the
//! service would let calls through once a release appears, without the counter
//! moving. 4: stopped, but no nonce (a 403 body): it proves what was said, not
//! when, so an old body passes as well as a new one. 2 verified and running,
//! 1 refused: the receipt was checked and is not what it claims. 5 not
//! checked: the check did not run because of the verifier's own inputs
//! (arguments, AK file, PCR reference, a receipt file that cannot be read),
//! so nothing is known about the receipt. A script that tests for 0 accepts
//! only the strongest claim.
//! `interval`: 0 the stop held, 1 refused, 5 not checked.

use std::fs;
use std::process::ExitCode;

use attest_appraise::{verify_stop_interval, verify_stop_receipt, AkKey, StopBasis, StopTrust};
use attest_envelope::{encode_pcr_selection, DEVICE_ID_LEN};
use attest_stop::{Kind, NONCE_MAX, NONCE_MIN};
use sha2::{Digest, Sha256};

/// What the stop service quotes (`PCR_SPEC` in crates/stop): sha256:0,1,8.
const PCRS: [u32; 3] = [0, 1, 8];
const BITMAP: [u8; 3] = [0x03, 0x01, 0x00];
const SHA256: u16 = 0x000B;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("nonce") if args.len() == 1 => nonce().map(|()| 0).map_err(Fail::NotChecked),
        Some("check") => check(&args[1..]),
        Some("interval") => interval(&args[1..]),
        _ => Err(Fail::NotChecked(USAGE.into())),
    };
    ExitCode::from(outcome(r))
}

/// Why a check gave no verdict on the device. `Refused`: the receipt was
/// checked and is not what it claims (signature, format, nonce, PCRs,
/// device, size). `NotChecked`: the check did not run, because of the
/// verifier's own inputs (arguments, the AK file, the PCR reference, a
/// receipt file that cannot be read); nothing is known about the receipt.
#[derive(Debug)]
enum Fail {
    Refused(String),
    NotChecked(String),
}

/// Errors of the receipt check itself are refusals.
impl From<String> for Fail {
    fn from(e: String) -> Self {
        Fail::Refused(e)
    }
}

/// Exit status for a result of `check`, `interval` or `nonce`, printing the
/// verdict line for a failure: 1 refused, 5 not checked.
fn outcome(r: Result<u8, Fail>) -> u8 {
    match r {
        Ok(code) => code,
        Err(Fail::Refused(e)) => {
            eprintln!("tactiq-stop-verify: {e}");
            println!("VERDICT     REFUSED");
            1
        }
        Err(Fail::NotChecked(e)) => {
            eprintln!("tactiq-stop-verify: {e}");
            println!("VERDICT     NOT CHECKED");
            5
        }
    }
}

const USAGE: &str = "usage:\n  tactiq-stop-verify nonce\n  tactiq-stop-verify check RECEIPT --ak FILE --device ID \
                     --pcr-ref FILE [--slot A|B] (--nonce HEX | --no-nonce)\n  tactiq-stop-verify interval FIRST SECOND --ak FILE \
                     --device ID --pcr-ref FILE [--slot A|B] --nonce-first HEX --nonce-second HEX";

/// Largest input read. A stop receipt of the reference board is under 1 KB,
/// a PCR reference about 5 KB; a file past this is refused before it is read.
const INPUT_MAX: u64 = 1 << 20;

/// Read at most INPUT_MAX bytes; a file past it is refused unread.
fn read(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f = fs::File::open(path).map_err(|e| format!("read {path}: {e}"))?;
    let mut b = Vec::new();
    f.take(INPUT_MAX + 1).read_to_end(&mut b).map_err(|e| format!("read {path}: {e}"))?;
    if b.len() as u64 > INPUT_MAX {
        return Err(format!("read {path}: larger than {INPUT_MAX} bytes"));
    }
    Ok(b)
}

/// A receipt is read like any input, but its size is a property of the
/// evidence: a receipt past INPUT_MAX is refused, while a receipt file that
/// cannot be opened or read leaves the check not done.
fn read_receipt(path: &str) -> Result<Vec<u8>, Fail> {
    use std::io::Read;
    let nc = |e: std::io::Error| Fail::NotChecked(format!("read {path}: {e}"));
    let f = fs::File::open(path).map_err(nc)?;
    let mut b = Vec::new();
    f.take(INPUT_MAX + 1).read_to_end(&mut b).map_err(nc)?;
    if b.len() as u64 > INPUT_MAX {
        return Err(Fail::Refused(format!("read {path}: larger than {INPUT_MAX} bytes")));
    }
    Ok(b)
}

fn read_text(path: &str) -> Result<String, String> {
    String::from_utf8(read(path)?).map_err(|e| format!("read {path}: {e}"))
}

fn nonce() -> Result<(), String> {
    use std::io::Read;
    let mut b = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    println!("{}", hex(&b));
    Ok(())
}

struct Opts<'a> {
    receipt: &'a str,
    ak: &'a str,
    device: &'a str,
    pcr_ref: &'a str,
    slot: Option<&'a str>,
    nonce: Option<Vec<u8>>,
}

fn opts(a: &[String]) -> Result<Opts<'_>, String> {
    let receipt = a.first().filter(|s| !s.starts_with("--")).ok_or(USAGE)?;
    let (mut ak, mut device, mut pcr_ref, mut slot, mut nonce, mut no_nonce) = (None, None, None, None, None, false);
    let mut i = 1;
    while i < a.len() {
        let val = || a.get(i + 1).map(String::as_str).ok_or_else(|| format!("{} needs a value", a[i]));
        match a[i].as_str() {
            "--ak" => ak = Some(val()?),
            "--device" => device = Some(val()?),
            "--pcr-ref" => pcr_ref = Some(val()?),
            "--slot" => slot = Some(val()?),
            "--nonce" => nonce = Some(unhex(val()?)?),
            "--no-nonce" => {
                no_nonce = true;
                i += 1;
                continue;
            }
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
        i += 2;
    }
    let nonce = match (nonce, no_nonce) {
        (Some(n), false) => {
            if n.len() < NONCE_MIN || n.len() > NONCE_MAX {
                return Err(format!("--nonce: {} bytes, must be {NONCE_MIN}..={NONCE_MAX}", n.len()));
            }
            Some(n)
        }
        (None, true) => None,
        _ => return Err("give exactly one of --nonce HEX and --no-nonce".into()),
    };
    Ok(Opts {
        receipt,
        ak: ak.ok_or("--ak is required")?,
        device: device.ok_or("--device is required")?,
        pcr_ref: pcr_ref.ok_or("--pcr-ref is required")?,
        slot,
        nonce,
    })
}

fn check(a: &[String]) -> Result<u8, Fail> {
    let nc = Fail::NotChecked;
    let o = opts(a).map_err(nc)?;
    let receipt = read_receipt(o.receipt)?;
    let ak_bytes = read(o.ak).map_err(nc)?;
    let ak = AkKey::from_tpm2b_public(&ak_bytes).map_err(|e| nc(format!("{}: {e}", o.ak)))?;
    let ref_text = read_text(o.pcr_ref).map_err(nc)?;
    let (composite, ref_note) = reference_composite(&ref_text, o.slot).map_err(nc)?;
    let device_id = device_id(o.device).map_err(nc)?;

    let f = verify_stop_receipt(
        &receipt,
        &StopTrust {
            ak: &ak,
            device_id,
            pcr_selection: encode_pcr_selection(SHA256, BITMAP),
            pcr_composite: composite,
            nonce: o.nonce.as_deref(),
        },
    )?;

    println!("receipt     {} ({} bytes)", o.receipt, receipt.len());
    println!("device      {}", o.device);
    println!("ak          name {}", hex(ak.name()));
    println!("build       PCR 0, 1, 8 equal to {}{ref_note}", o.pcr_ref);
    match &o.nonce {
        Some(n) => println!("fresh       yes: answers nonce {}", hex(n)),
        None => println!("fresh       no: no nonce, proves what was said, not when"),
    }
    match f.kind {
        Kind::Status => println!("kind        status answer"),
        Kind::Refusal { request_digest } => println!("kind        refusal of one call, request {}", hex(&request_digest)),
    }
    let parity = if f.stop_epoch % 2 == 1 { "odd" } else { "even" };
    println!("counter     {} ({parity}), read and signed by the TPM", f.stop_epoch);
    println!("policy      sha256 {}", hex(&f.policy_digest));
    let basis = f.basis();
    match basis {
        StopBasis::Counter => {
            println!("basis       the counter is odd, as the TPM read it; in the build named above every call is refused at an odd counter")
        }
        StopBasis::NoRelease => {
            println!("basis       even counter, the stop service found no valid operator release for it");
            println!("            (the service's finding, not the TPM's: a release for this counter would let calls through)");
        }
        StopBasis::Running => {
            println!("basis       even counter, the stop service found the operator's release for it");
            println!("            (the release itself is not in the receipt and was not checked here)");
        }
    }
    let (verdict, code) = verdict(basis, f.fresh);
    println!("VERDICT     {verdict}");
    Ok(code)
}

/// The verdict line and exit status of `check`. Only a stop the TPM's counter
/// says, in an answer to the verifier's nonce, exits 0; a weaker stop exits
/// non-zero, so a script testing for 0 cannot take it for the strong one.
fn verdict(basis: StopBasis, fresh: bool) -> (&'static str, u8) {
    match (basis, fresh) {
        (StopBasis::Running, true) => ("RUNNING", 2),
        (StopBasis::Running, false) => ("RUNNING, not fresh", 2),
        (StopBasis::Counter, true) => ("STOPPED", 0),
        (StopBasis::NoRelease, true) => ("STOPPED, on the stop service's word", 3),
        (StopBasis::Counter, false) => ("STOPPED, not fresh", 4),
        (StopBasis::NoRelease, false) => ("STOPPED, on the stop service's word, not fresh", 4),
    }
}

fn interval(a: &[String]) -> Result<u8, Fail> {
    let (first, second) = match (a.first(), a.get(1)) {
        (Some(f), Some(s)) if !f.starts_with("--") && !s.starts_with("--") => (f.as_str(), s.as_str()),
        _ => return Err(Fail::NotChecked(USAGE.into())),
    };
    let IntervalInputs { ak, composite, ref_note, n1, n2, device, device_id, pcr_path } =
        interval_inputs(&a[2..]).map_err(Fail::NotChecked)?;
    let r1 = read_receipt(first)?;
    let r2 = read_receipt(second)?;
    let t = StopTrust {
        ak: &ak,
        device_id,
        pcr_selection: encode_pcr_selection(SHA256, BITMAP),
        pcr_composite: composite,
        nonce: None,
    };
    let v = verify_stop_interval(&r1, &n1, &r2, &n2, &t)?;

    println!("first       {first}: answers nonce {}", hex(&n1));
    println!("second      {second}: answers nonce {}", hex(&n2));
    println!("device      {device}");
    println!("ak          name {}", hex(ak.name()));
    println!("build       PCR 0, 1, 8 equal to {pcr_path}{ref_note}, at both ends");
    println!("counter     {} (odd) at both ends, read and signed by the TPM", v.stop_epoch);
    println!(
        "tpm boot    resetCount {}, restartCount {} at both ends: no reboot and no resume in between",
        v.from.reset_count, v.from.restart_count
    );
    println!("tpm clock   {} to {} ms, {} ms apart (TPM time, not wall time)", v.from.clock, v.to.clock, v.held_ms());
    println!("basis       the counter never moved and the TPM did not reboot; in the build named above every call is refused at an odd counter");
    println!("not shown   that no command reached a process: that is an observation of the process, not of this device");
    println!("VERDICT     HELD");
    Ok(0)
}

/// The verifier's own inputs of `interval`; an error here means not checked.
struct IntervalInputs<'a> {
    ak: AkKey,
    composite: [u8; 32],
    ref_note: String,
    n1: Vec<u8>,
    n2: Vec<u8>,
    device: &'a str,
    device_id: [u8; DEVICE_ID_LEN],
    pcr_path: &'a str,
}

fn interval_inputs(a: &[String]) -> Result<IntervalInputs<'_>, String> {
    let (mut ak, mut device, mut pcr_ref, mut slot, mut n1, mut n2) = (None, None, None, None, None, None);
    let mut i = 0;
    while i < a.len() {
        let val = a.get(i + 1).map(String::as_str).ok_or_else(|| format!("{} needs a value", a[i]))?;
        match a[i].as_str() {
            "--ak" => ak = Some(val),
            "--device" => device = Some(val),
            "--pcr-ref" => pcr_ref = Some(val),
            "--slot" => slot = Some(val),
            "--nonce-first" => n1 = Some(unhex(val)?),
            "--nonce-second" => n2 = Some(unhex(val)?),
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
        i += 2;
    }
    let (n1, n2) = (n1.ok_or("--nonce-first is required")?, n2.ok_or("--nonce-second is required")?);
    for (n, name) in [(&n1, "--nonce-first"), (&n2, "--nonce-second")] {
        if n.len() < NONCE_MIN || n.len() > NONCE_MAX {
            return Err(format!("{name}: {} bytes, must be {NONCE_MIN}..={NONCE_MAX}", n.len()));
        }
    }
    let (ak_path, pcr_path) = (ak.ok_or("--ak is required")?, pcr_ref.ok_or("--pcr-ref is required")?);
    let device = device.ok_or("--device is required")?;
    let ak_bytes = read(ak_path)?;
    let ak = AkKey::from_tpm2b_public(&ak_bytes).map_err(|e| format!("{ak_path}: {e}"))?;
    let ref_text = read_text(pcr_path)?;
    let (composite, ref_note) = reference_composite(&ref_text, slot)?;
    let device_id = device_id(device)?;
    Ok(IntervalInputs { ak, composite, ref_note, n1, n2, device, device_id, pcr_path })
}

/// SHA-256 over the reference values of PCR 0, 1 and 8, in that order: what
/// the TPM's `pcrDigest` is for a device booted into that build.
fn reference_composite(text: &str, slot: Option<&str>) -> Result<([u8; 32], String), String> {
    let doc: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("pcr reference: {e}"))?;
    let format = doc["format"].as_str().unwrap_or("");
    if format != "tactiq-pcr-reference/1" && format != "tactiq-pcr-reference/2" {
        return Err(format!("pcr reference: format {format:?}, want tactiq-pcr-reference/1 or /2"));
    }
    if doc["bank"].as_str() != Some("sha256") {
        return Err("pcr reference: bank is not sha256".into());
    }
    let mut h = Sha256::new();
    let mut per_slot = false;
    for i in PCRS {
        let v = &doc["pcr"][i.to_string()];
        let hexval = match (v, slot) {
            (serde_json::Value::String(s), _) => s.as_str(),
            (serde_json::Value::Object(m), Some(s)) => {
                per_slot = true;
                m.get(s)
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| format!("pcr reference: PCR {i} has no value for slot {s}"))?
            }
            (serde_json::Value::Object(_), None) => {
                return Err(format!("pcr reference: PCR {i} differs per slot; give --slot"))
            }
            _ => return Err(format!("pcr reference: no PCR {i}")),
        };
        let b = unhex(hexval).map_err(|e| format!("pcr reference: PCR {i}: {e}"))?;
        if b.len() != 32 {
            return Err(format!("pcr reference: PCR {i} is {} bytes, want 32", b.len()));
        }
        h.update(&b);
    }
    let note = match (per_slot, slot) {
        (true, Some(s)) => format!(", slot {s}"),
        (false, Some(s)) => format!(" (same for every slot; --slot {s} not needed)"),
        _ => String::new(),
    };
    Ok((h.finalize().into(), note))
}

fn device_id(s: &str) -> Result<[u8; DEVICE_ID_LEN], String> {
    if s.is_empty() || s.len() > DEVICE_ID_LEN || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("--device {s:?}: 1..={DEVICE_ID_LEN} printable ASCII characters"));
    }
    let mut d = [0u8; DEVICE_ID_LEN];
    d[..s.len()].copy_from_slice(s.as_bytes());
    Ok(d)
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not an even number of hex digits".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn doc(pcr1: &str) -> String {
        format!(r#"{{"format":"tactiq-pcr-reference/2","bank":"sha256","pcr":{{"0":"{ZERO}","1":{pcr1},"8":"{ZERO}"}}}}"#)
    }

    #[test]
    fn the_composite_is_over_pcr_0_1_8_in_order() {
        let (c, _) = reference_composite(&doc(&format!("\"{ZERO}\"")), None).unwrap();
        assert_eq!(c, <[u8; 32]>::from(Sha256::digest([0u8; 96])));
    }

    #[test]
    fn a_per_slot_pcr_needs_the_slot() {
        let one = "11".repeat(32);
        let d = doc(&format!(r#"{{"A":"{ZERO}","B":"{one}"}}"#));
        assert!(reference_composite(&d, None).is_err());
        assert!(reference_composite(&d, Some("C")).is_err());
        let (a, _) = reference_composite(&d, Some("A")).unwrap();
        let (b, _) = reference_composite(&d, Some("B")).unwrap();
        assert_ne!(a, b);
    }

    /// `check` on the real swtpm receipts of attest-appraise (device
    /// `TACTIQ-SWTPM-01`, PCRs 0, 1 and 8 at zero, nonces as in
    /// `tests/stop_receipt_swtpm.rs`). Before this change all three stopped
    /// receipts exited 0.
    fn run_check(receipt: &str, nonce: Option<&str>) -> u8 {
        let fx = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/attest-appraise/tests/fixtures/stop/");
        let pcr = std::env::temp_dir().join(format!("stop-verify-pcr-{}-{receipt}.json", std::process::id()));
        fs::write(&pcr, doc(&format!("\"{ZERO}\""))).unwrap();
        let mut a: Vec<String> = vec![
            format!("{fx}{receipt}"),
            "--ak".into(),
            format!("{fx}ak.pub"),
            "--device".into(),
            "TACTIQ-SWTPM-01".into(),
            "--pcr-ref".into(),
            pcr.to_string_lossy().into_owned(),
        ];
        match nonce {
            Some(n) => a.extend(["--nonce".into(), n.into()]),
            None => a.push("--no-nonce".into()),
        }
        let code = check(&a).unwrap();
        fs::remove_file(&pcr).ok();
        code
    }

    const N1: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const N2: &str = "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5";

    #[test]
    fn only_a_fresh_stop_on_the_counter_exits_0() {
        assert_eq!(run_check("odd-stopped.tqsr", Some(N1)), 0);
        assert_eq!(run_check("even-norelease.tqsr", Some(N2)), 3);
        assert_eq!(run_check("refusal.tqsr", None), 4);
        assert_eq!(run_check("even-running.tqsr", Some(N2)), 2);
    }

    #[test]
    fn every_weaker_stop_exits_non_zero() {
        for b in [StopBasis::Counter, StopBasis::NoRelease, StopBasis::Running] {
            for fresh in [true, false] {
                let (_, code) = verdict(b, fresh);
                assert_eq!(code == 0, b == StopBasis::Counter && fresh, "{b:?} fresh={fresh}");
            }
        }
    }

    /// A check that could not run is not a refusal of the receipt: an agent
    /// or a script must tell "this receipt is false" from "nothing was checked".
    #[test]
    fn a_check_that_did_not_run_is_not_a_refusal() {
        let fx = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/attest-appraise/tests/fixtures/stop/");
        let pcr = std::env::temp_dir().join(format!("stop-verify-pcr-{}-nc.json", std::process::id()));
        fs::write(&pcr, doc(&format!("\"{ZERO}\""))).unwrap();
        let pcr = pcr.to_string_lossy().into_owned();
        let args = |receipt: &str, ak: &str| -> Vec<String> {
            [receipt, "--ak", ak, "--device", "TACTIQ-SWTPM-01", "--pcr-ref", &pcr, "--nonce", N1]
                .iter()
                .map(|s| s.to_string())
                .collect()
        };
        let good = format!("{fx}odd-stopped.tqsr");
        let ak = format!("{fx}ak.pub");
        assert_eq!(outcome(check(&args(&good, &ak))), 0);
        // one byte of the receipt changed: a false receipt
        let mut b = fs::read(&good).unwrap();
        let k = b.len() - 40;
        b[k] ^= 1;
        let bad = std::env::temp_dir().join(format!("stop-verify-bad-{}.tqsr", std::process::id()));
        fs::write(&bad, &b).unwrap();
        assert_eq!(outcome(check(&args(&bad.to_string_lossy(), &ak))), 1);
        // nothing to check with, or nothing to check
        assert_eq!(outcome(check(&args(&good, "/nonexistent/ak.pub"))), 5);
        assert_eq!(outcome(check(&args("/nonexistent/receipt.tqsr", &ak))), 5);
        assert_eq!(outcome(check(&[good.clone(), "--ak".into(), ak.clone()])), 5);
        fs::remove_file(&bad).ok();
    }

    #[test]
    fn another_format_or_bank_is_refused() {
        let d = doc(&format!("\"{ZERO}\""));
        assert!(reference_composite(&d.replace("reference/2", "reference/9"), None).is_err());
        assert!(reference_composite(&d.replace("\"sha256\"", "\"sha1\""), None).is_err());
        assert!(reference_composite(&d.replace(&format!("\"8\":\"{ZERO}\""), "\"8\":\"00\""), None).is_err());
    }
}
