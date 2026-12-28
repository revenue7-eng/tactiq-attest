//! tactiq-envelope-verify: check one attestation envelope of tactiq-agent on
//! the verifier's machine, offline.
//!
//!   check STEM   check `STEM.msg`, `STEM.attest`, `STEM.sig` and, if present,
//!                the evidence bundle `STEM.bundle`. A missing `.bundle` is
//!                the empty bundle. `STEM.tag` is the agent's text label of the
//!                envelope, not evidence, and is not read.
//!
//! What `check` is given, and where it should come from:
//!
//!   --ak FILE        the AK as `TPM2B_PUBLIC`: `tactiq-registrar verify
//!                    --emit-ak` from the device's registration record. Taken
//!                    from the device itself it proves only that the envelope
//!                    and the file came from the same key.
//!   --device ID      the device the envelope is expected from.
//!   --pcr-ref FILE   the reference of the build the verifier accepts
//!                    (`tactiq-pcr-reference/1` or `/2`, mk-pcr-reference.py);
//!                    `--slot` when PCR 1 differs per slot. The PCRs it lists
//!                    are the selection the envelope must have quoted.
//!   --highest-accepted N
//!                    optional: the highest counter you have already accepted
//!                    from this device. An envelope whose signed counter is not
//!                    above it is refused as Stale. The tool keeps nothing: the
//!                    number is yours to keep between runs.
//!   --nonce HEX      optional: the challenge you gave the device
//!                    (`tactiq-agent attest --nonce HEX`, 32..128 hex digits).
//!                    The envelope must carry exactly this nonce in its bundle;
//!                    the bundle is bound to the signed `evidence_hash`, and the
//!                    quote to the message, so the TPM signed after you chose
//!                    it. Without the option, an envelope that carries a nonce
//!                    is refused: it answers a challenge you did not name.
//!   --ima-log FILE   optional: the device's IMA list in binary form
//!                    (`/sys/kernel/security/ima/binary_runtime_measurements`
//!                    or its `_sha256` twin), copied after the envelope was
//!                    made. The PCRs the envelope quotes beyond those of the
//!                    reference (10, or 10 to 12 where the policy measures data
//!                    reads into 11 and 12) take their values from the list;
//!                    the reference must not list a PCR the list extends. The
//!                    check finds the prefix of the list whose replay, with the
//!                    reference's PCRs, gives the quoted digest; entries after
//!                    it were measured after the quote. The envelope must quote
//!                    PCR 10 and every PCR the list extends: a PCR left out of
//!                    the quote would leave its entries unchecked.
//!   --log-pcrs LIST  with --ima-log: the PCRs the device's IMA policy extends,
//!                    as `10,11,12`, from the build's published description and
//!                    not from the device. The envelope must quote all of them.
//!                    The list comes from the device, so without this option a
//!                    PCR missing from the quote and struck from the list as
//!                    well is not noticed; the output says so.
//!
//! The check is `attest_appraise::authenticate_envelope` and
//! `attest_appraise::appraise`, stateless. It answers: was this envelope
//! signed through a TPM quote by this device's AK, does the quote commit to
//! this message, is the bundle the one that was signed over, and was the
//! measured state the reference's at the moment of signing. Whether this is
//! the device's latest envelope needs the highest counter already accepted
//! from the device. The tool does not keep it; given `--highest-accepted`, it
//! applies it, in the verifier's order: authenticity, then freshness, then
//! state.
//!
//! Exit status: 0 accepted, 1 refused.

mod ima;

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use attest_appraise::{appraise, authenticate_envelope, AkKey, Binding, PcrSelection, ReferenceSet, TrustEntry};
use attest_envelope::{encode_pcr_selection, parse_bundle, DEVICE_ID_LEN, TAG_VERIFIER_NONCE};
use sha2::{Digest, Sha256};

const SHA256: u16 = 0x000B;

const USAGE: &str = "usage:\n  tactiq-envelope-verify check STEM --ak FILE --device ID --pcr-ref FILE [--slot A|B] [--highest-accepted N] [--nonce HEX] [--ima-log FILE [--log-pcrs LIST]]";

/// Accepted length of a verifier nonce in bytes, inclusive: the bounds of
/// `attest_stop::NONCE_MIN` and `NONCE_MAX`, which the agent applies too.
const NONCE_MIN: usize = 16;
const NONCE_MAX: usize = 64;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("check") => check(&args[1..]),
        _ => Err(USAGE.into()),
    };
    match r {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("tactiq-envelope-verify: {e}");
            println!("VERDICT     REFUSED");
            ExitCode::from(1)
        }
    }
}

struct Opts<'a> {
    stem: &'a str,
    ak: &'a str,
    device: &'a str,
    pcr_ref: &'a str,
    slot: Option<&'a str>,
    highest: Option<u64>,
    nonce: Option<Vec<u8>>,
    ima_log: Option<&'a str>,
    log_pcrs: Option<Vec<u32>>,
}

fn opts(a: &[String]) -> Result<Opts<'_>, String> {
    let stem = a.first().filter(|s| !s.starts_with("--")).ok_or(USAGE)?;
    let (mut ak, mut device, mut pcr_ref, mut slot, mut highest, mut nonce, mut ima_log, mut log_pcrs) =
        (None, None, None, None, None, None, None, None);
    let mut i = 1;
    while i < a.len() {
        let val = a.get(i + 1).map(String::as_str).ok_or_else(|| format!("{} needs a value", a[i]))?;
        match a[i].as_str() {
            "--ak" => ak = Some(val),
            "--device" => device = Some(val),
            "--pcr-ref" => pcr_ref = Some(val),
            "--slot" => slot = Some(val),
            "--highest-accepted" => {
                highest = Some(val.parse::<u64>().map_err(|_| format!("--highest-accepted {val:?}: not a counter"))?)
            }
            "--nonce" => {
                let n = unhex(val).map_err(|e| format!("--nonce: {e}"))?;
                if n.len() < NONCE_MIN || n.len() > NONCE_MAX {
                    return Err(format!("--nonce: {} bytes, must be {NONCE_MIN}..={NONCE_MAX}", n.len()));
                }
                nonce = Some(n)
            }
            "--ima-log" => ima_log = Some(val),
            "--log-pcrs" => log_pcrs = Some(pcr_list(val).map_err(|e| format!("--log-pcrs {val:?}: {e}"))?),
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
        i += 2;
    }
    if log_pcrs.is_some() && ima_log.is_none() {
        return Err("--log-pcrs needs --ima-log: without the list those PCRs have no value to compare".into());
    }
    Ok(Opts {
        stem,
        ak: ak.ok_or("--ak is required")?,
        device: device.ok_or("--device is required")?,
        pcr_ref: pcr_ref.ok_or("--pcr-ref is required")?,
        slot,
        highest,
        nonce,
        ima_log,
        log_pcrs,
    })
}

/// PCR numbers separated by commas, sorted, each once.
fn pcr_list(s: &str) -> Result<Vec<u32>, String> {
    let mut v = Vec::new();
    for x in s.split(',') {
        match x.parse::<u32>() {
            Ok(i) if i < 24 => v.push(i),
            _ => return Err(format!("{x:?} is not a PCR number")),
        }
    }
    v.sort_unstable();
    v.dedup();
    Ok(v)
}

/// The PCR the kernel extends with the first entry of every list
/// (`boot_aggregate`), and with every rule that names no other.
const IMA_PCR: u32 = 10;

/// The PCRs an envelope checked with a list must have quoted: PCR 10, those
/// the list extends and those the verifier named.
fn must_quote(in_list: &[u32], named: &[u32]) -> Vec<u32> {
    let mut v = [&[IMA_PCR], in_list, named].concat();
    v.sort_unstable();
    v.dedup();
    v
}

/// Largest input read, except the IMA list (ima::MAX_LIST, which the parser
/// already held to, but only after reading the whole file). The envelope
/// files of the reference board are under 200 bytes, a PCR reference about
/// 5 KB; a file past this is not ours and is refused before it is read.
const INPUT_MAX: u64 = 1 << 20;

/// Read at most `max` bytes; a file past it is refused unread. The length is
/// taken from what is read, not only from metadata, so a file that grows
/// between the two is still caught.
fn read_max(path: &str, max: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f = fs::File::open(path).map_err(|e| format!("read {path}: {e}"))?;
    let mut b = Vec::new();
    f.take(max + 1).read_to_end(&mut b).map_err(|e| format!("read {path}: {e}"))?;
    if b.len() as u64 > max {
        return Err(format!("read {path}: larger than {max} bytes"));
    }
    Ok(b)
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    read_max(path, INPUT_MAX)
}

fn read_text(path: &str) -> Result<String, String> {
    String::from_utf8(read(path)?).map_err(|e| format!("read {path}: {e}"))
}

fn check(a: &[String]) -> Result<u8, String> {
    let o = opts(a)?;
    let msg = read(&format!("{}.msg", o.stem))?;
    let attest = read(&format!("{}.attest", o.stem))?;
    let sig = read(&format!("{}.sig", o.stem))?;
    let bundle_path = format!("{}.bundle", o.stem);
    let bundle = if Path::new(&bundle_path).exists() { read(&bundle_path)? } else { Vec::new() };

    let ak = AkKey::from_tpm2b_public(&read(o.ak)?).map_err(|e| format!("{}: {e}", o.ak))?;
    let ref_text = read_text(o.pcr_ref)?;
    let (ref_pcrs, ref_note) = reference_pcrs(&ref_text, o.slot)?;
    let ima_list = match o.ima_log {
        None => None,
        Some(path) => {
            let (entries, dlen) = ima::parse(&read_max(path, ima::MAX_LIST as u64)?).map_err(|e| format!("{path}: {e}"))?;
            let mut in_list: Vec<u32> = entries.iter().map(|e| e.pcr).collect();
            in_list.sort_unstable();
            in_list.dedup();
            if let Some((i, _)) = ref_pcrs.iter().find(|(i, _)| in_list.contains(i)) {
                return Err(format!(
                    "{}: the reference fixes PCR {i}, which the IMA list extends; with --ima-log that PCR comes from the list",
                    o.pcr_ref
                ));
            }
            Some((path, entries, dlen, in_list))
        }
    };
    let want = device_id(o.device)?;

    println!("envelope    {} (.msg {} bytes, .attest {}, .sig {}, bundle {})", o.stem, msg.len(), attest.len(), sig.len(), bundle.len());
    println!("device      {}", o.device);
    println!("ak          name {}", hex(ak.name()));

    let auth = authenticate_envelope(&msg, Some(&attest), &sig, &bundle, |id| {
        (id == &want).then(|| TrustEntry::Ak(ak.clone()))
    });
    let auth = match auth {
        Ok(a) => a,
        Err(e) => {
            println!("refused at  signature, quote and bundle checks: {}", e.detail);
            println!("VERDICT     REJECT {:?}", attest_appraise::Reason::from(e.reason));
            return Ok(1);
        }
    };
    let binding = match auth.binding() {
        Binding::TpmQuote => "TPM quote under the AK, committing to the message",
        _ => "not a TPM quote",
    };
    println!("signed      {binding}; bundle bound to the signed evidence_hash");
    // The bundle is authenticated now (gate 1, step 8), so what it says about
    // the challenge is the device's signed statement, not the file's.
    match challenge(auth.evidence(), o.nonce.as_deref()) {
        Ok(line) => println!("challenge   {line}"),
        Err(e) => {
            println!("refused at  challenge: {e}");
            println!("VERDICT     REJECT NonceMismatch");
            return Ok(1);
        }
    }
    match o.highest {
        None => println!("counter     {} (as signed; not compared: no --highest-accepted given)", auth.counter()),
        Some(h) if auth.counter() <= h => {
            println!("counter     {} is not above the highest you accepted, {h}", auth.counter());
            println!("VERDICT     REJECT {:?}", attest_appraise::Reason::Stale);
            return Ok(1);
        }
        Some(h) => println!("counter     {} is above the highest you accepted, {h}", auth.counter()),
    }

    let (selection, composites, pcrs, ima_note) = match &ima_list {
        None => {
            let (sel, c, list) = composite(&ref_pcrs, &[]);
            (sel, vec![c], list, String::new())
        }
        Some((path, entries, dlen, in_list)) => {
            // What the PCRs beyond the reference are is read from the signed
            // selection: the device chose them, the list must explain them.
            let quoted = selected(auth.pcr_selection())?;
            let extra: Vec<u32> = quoted.iter().copied().filter(|i| !ref_pcrs.iter().any(|(r, _)| r == i)).collect();
            let form = if *dlen == 20 { "SHA-1" } else { "SHA-256" };
            let names = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
            println!(
                "ima list    {path}: {} entries for PCR {}, {form} digests, each checked against its data",
                entries.len(),
                names(in_list)
            );
            if extra.is_empty() {
                println!("refused at  ima: the envelope quotes no PCR beyond the reference's, so the list has nothing to establish");
                println!("VERDICT     REJECT {:?}", attest_appraise::Reason::UnrecognizedState);
                return Ok(1);
            }
            let unexplained: Vec<u32> = extra.iter().copied().filter(|i| !in_list.contains(i)).collect();
            if !unexplained.is_empty() {
                println!("ima note    PCR {} quoted but never extended by the list: taken as reset (all zero)", names(&unexplained));
            }
            let left_out: Vec<u32> = must_quote(in_list, o.log_pcrs.as_deref().unwrap_or(&[]))
                .into_iter()
                .filter(|i| !quoted.contains(i))
                .collect();
            if !left_out.is_empty() {
                println!("refused at  ima: the envelope does not quote PCR {}; what was measured into it is not shown", names(&left_out));
                println!("VERDICT     REJECT {:?}", attest_appraise::Reason::UnrecognizedState);
                return Ok(1);
            }
            if o.log_pcrs.is_none() {
                println!("ima note    no --log-pcrs given: a PCR absent from both the quote and the list would not be noticed");
            }
            let prefixes = ima::replay(entries, &extra);
            let cs: Vec<[u8; 32]> = prefixes
                .iter()
                .map(|vals| {
                    let ex: Vec<(u32, [u8; 32])> = extra.iter().copied().zip(vals.iter().copied()).collect();
                    composite(&ref_pcrs, &ex).1
                })
                .collect();
            match cs.iter().position(|c| c == auth.pcr_hash()) {
                Some(k) => {
                    let at = |i: usize| {
                        let e: &ima::Entry = &entries[i];
                        let what = match &e.path {
                            // the path is the device's text: escaped before it is printed
                            Some(p) => attest_envelope::escape_untrusted(p),
                            None => format!("({})", e.name),
                        };
                        let v = if e.violation { " [violation]" } else { "" };
                        format!("{what} (PCR {}){v}", e.pcr)
                    };
                    let mut per = Vec::new();
                    for p in &extra {
                        per.push(format!("{} for PCR {p}", entries[..k].iter().filter(|e| e.pcr == *p).count()));
                    }
                    println!(
                        "ima quoted  PCR {} are the list replayed through entry {k} of {} ({}); {} later entries were measured after the quote",
                        names(&extra),
                        entries.len(),
                        per.join(", "),
                        entries.len() - k
                    );
                    if k > 0 {
                        println!("ima first   {}", at(0));
                        println!("ima last    {} (entry {k}, the last one the quote covers)", at(k - 1));
                    }
                    let v = entries[..k].iter().filter(|e| e.violation && extra.contains(&e.pcr)).count();
                    if v > 0 {
                        println!("ima note    {v} violation entries within the quoted part: a file was measured while open for writing, or the list overflowed");
                    }
                }
                None => println!(
                    "ima quoted  no prefix of the list, with the reference's PCR {}, gives the quoted digest: \
                     either those PCRs are not the reference's or the list is not this boot's",
                    names(&ref_pcrs.iter().map(|(i, _)| *i).collect::<Vec<_>>())
                ),
            }
            let ex: Vec<(u32, [u8; 32])> = extra.iter().map(|i| (*i, [0u8; 32])).collect();
            let (sel, _, list) = composite(&ref_pcrs, &ex);
            (sel, cs, list, format!(", PCR {} from the IMA list", names(&extra)))
        }
    };
    let refs = ReferenceSet::new(PcrSelection::from_canonical(&selection), composites);
    let v = appraise(&auth, &refs);
    println!("build       PCR {pcrs} against {}{ref_note}{ima_note}", o.pcr_ref);
    if ima_list.is_none() {
        println!("not shown   what ran after the boot: no --ima-log given, only the reference's PCRs are compared");
    }
    match (o.highest, o.nonce.is_some()) {
        (None, false) => println!("not shown   that this is the device's latest envelope: that needs the highest counter already accepted from it, or a nonce"),
        (None, true) => println!("freshness   the TPM signed after you chose the nonce; using each nonce once is up to you"),
        (Some(_), _) => println!("freshness   judged against the counter you gave; keeping it honestly between runs is up to you"),
    }
    if v.is_accept() {
        println!("VERDICT     ACCEPT");
        Ok(0)
    } else {
        println!("VERDICT     REJECT {:?}", v.reason);
        Ok(1)
    }
}

/// The verifier nonce sections of an authenticated bundle against the one the
/// checker gave. Same rule as the stop receipt: at most one in the bundle,
/// present and equal when a nonce was given, absent when not.
fn challenge(bundle: &[u8], want: Option<&[u8]>) -> Result<String, String> {
    let sections = parse_bundle(bundle).map_err(|e| format!("bundle: {e}"))?;
    let got: Vec<&[u8]> = sections.iter().filter(|s| s.tag == TAG_VERIFIER_NONCE).map(|s| s.body).collect();
    if got.len() > 1 {
        return Err(format!("the bundle carries {} nonces; one challenge has one answer", got.len()));
    }
    match (want, got.first()) {
        (Some(w), Some(g)) if *g == w => Ok(format!("bound to the nonce you gave ({} bytes)", w.len())),
        (Some(_), Some(g)) => Err(format!("the envelope answers another challenge ({})", hex(g))),
        (Some(_), None) => Err("the envelope carries no nonce; it is not an answer to this challenge".into()),
        (None, Some(g)) => Err(format!(
            "the envelope carries a nonce ({}), but none was given to check it against; give --nonce",
            hex(g)
        )),
        (None, None) => Ok("none (no --nonce given, none in the bundle)".into()),
    }
}

/// The selection and composite a device booted into the referenced build
/// quotes: every PCR the reference lists, in index order, SHA-256 over their
/// values.
#[cfg(test)]
fn reference(text: &str, slot: Option<&str>) -> Result<([u8; 5], [u8; 32], String, String), String> {
    let (pcrs, note) = reference_pcrs(text, slot)?;
    let (sel, c, list) = composite(&pcrs, &[]);
    Ok((sel, c, list, note))
}

/// The PCR indices of a signed selection (SHA-256 bank, one bank).
fn selected(sel: &[u8; 5]) -> Result<Vec<u32>, String> {
    if u16::from_be_bytes([sel[0], sel[1]]) != SHA256 {
        return Err("the envelope's PCR selection is not the SHA-256 bank".into());
    }
    Ok((0..24u32).filter(|i| sel[2 + (*i / 8) as usize] & (1 << (*i % 8)) != 0).collect())
}

/// Selection, composite and printable PCR list of the reference's PCRs plus
/// `extra` (PCRs whose values come from elsewhere, the IMA list). Composite:
/// SHA-256 over the values in index order, as the TPM computes `pcrDigest`.
fn composite(pcrs: &[(u32, [u8; 32])], extra: &[(u32, [u8; 32])]) -> ([u8; 5], [u8; 32], String) {
    let mut all: Vec<(u32, [u8; 32])> = pcrs.to_vec();
    all.extend_from_slice(extra);
    all.sort_unstable_by_key(|(i, _)| *i);
    let mut bitmap = [0u8; 3];
    let mut h = Sha256::new();
    for (i, v) in &all {
        bitmap[(*i / 8) as usize] |= 1 << (*i % 8);
        h.update(v);
    }
    let list = all.iter().map(|(i, _)| i.to_string()).collect::<Vec<_>>().join(", ");
    (encode_pcr_selection(SHA256, bitmap), h.finalize().into(), list)
}

/// The PCR values a reference lists for this slot, in index order, and a note
/// on the slot for the output.
fn reference_pcrs(text: &str, slot: Option<&str>) -> Result<(Vec<(u32, [u8; 32])>, String), String> {
    let doc: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("pcr reference: {e}"))?;
    let format = doc["format"].as_str().unwrap_or("");
    if format != "tactiq-pcr-reference/1" && format != "tactiq-pcr-reference/2" {
        return Err(format!("pcr reference: format {format:?}, want tactiq-pcr-reference/1 or /2"));
    }
    if doc["bank"].as_str() != Some("sha256") {
        return Err("pcr reference: bank is not sha256".into());
    }
    let map = doc["pcr"].as_object().ok_or("pcr reference: no pcr map")?;
    let mut idx: Vec<u32> = Vec::new();
    for k in map.keys() {
        let i: u32 = k.parse().map_err(|_| format!("pcr reference: PCR index {k:?} is not a number"))?;
        if i > 23 {
            return Err(format!("pcr reference: PCR {i} is out of range"));
        }
        idx.push(i);
    }
    idx.sort_unstable();
    if idx.is_empty() {
        return Err("pcr reference: no PCRs".into());
    }
    let mut out = Vec::new();
    let mut per_slot = false;
    for &i in &idx {
        let v = &map[&i.to_string()];
        let hexval = match (v, slot) {
            (serde_json::Value::String(s), _) => s.as_str(),
            (serde_json::Value::Object(m), Some(s)) => {
                per_slot = true;
                m.get(s).and_then(|x| x.as_str()).ok_or_else(|| format!("pcr reference: PCR {i} has no value for slot {s}"))?
            }
            (serde_json::Value::Object(_), None) => return Err(format!("pcr reference: PCR {i} differs per slot; give --slot")),
            _ => return Err(format!("pcr reference: PCR {i} is not a value")),
        };
        let b = unhex(hexval).map_err(|e| format!("pcr reference: PCR {i}: {e}"))?;
        let b: [u8; 32] =
            b.as_slice().try_into().map_err(|_| format!("pcr reference: PCR {i} is {} bytes, want 32", b.len()))?;
        out.push((i, b));
    }
    let note = match (per_slot, slot) {
        (true, Some(s)) => format!(", slot {s}"),
        (false, Some(s)) => format!(" (same for every slot; --slot {s} not needed)"),
        _ => String::new(),
    };
    Ok((out, note))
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

    fn doc(pcrs: &[u32]) -> String {
        let body: Vec<String> = pcrs.iter().map(|i| format!("\"{i}\":\"{ZERO}\"")).collect();
        format!(r#"{{"format":"tactiq-pcr-reference/2","bank":"sha256","pcr":{{{}}}}}"#, body.join(","))
    }

    #[test]
    fn selection_and_composite_follow_the_listed_pcrs_in_index_order() {
        let (sel, c, list, _) = reference(&doc(&[9, 0, 1, 2, 3, 4, 5, 6, 7, 8]), None).unwrap();
        assert_eq!(sel, encode_pcr_selection(SHA256, [0xFF, 0x03, 0x00]));
        assert_eq!(c, <[u8; 32]>::from(Sha256::digest([0u8; 320])));
        assert_eq!(list, "0, 1, 2, 3, 4, 5, 6, 7, 8, 9");
    }

    #[test]
    fn a_per_slot_pcr_needs_the_slot() {
        let one = "11".repeat(32);
        let d = format!(r#"{{"format":"tactiq-pcr-reference/2","bank":"sha256","pcr":{{"0":"{ZERO}","1":{{"A":"{ZERO}","B":"{one}"}}}}}}"#);
        assert!(reference(&d, None).is_err());
        assert!(reference(&d, Some("C")).is_err());
        let (_, a, _, _) = reference(&d, Some("A")).unwrap();
        let (_, b, _, _) = reference(&d, Some("B")).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn a_signed_selection_reads_back_as_indices() {
        let sel = encode_pcr_selection(SHA256, [0xFF, 0x1F, 0x00]);
        assert_eq!(selected(&sel).unwrap(), (0..=12).collect::<Vec<u32>>());
        assert!(selected(&encode_pcr_selection(0x0004, [1, 0, 0])).is_err());
    }

    #[test]
    fn an_envelope_with_a_list_must_quote_ten_the_lists_and_the_named_pcrs() {
        assert_eq!(must_quote(&[], &[]), [10]);
        assert_eq!(must_quote(&[12], &[]), [10, 12]);
        assert_eq!(must_quote(&[10, 12], &[10, 11, 12]), [10, 11, 12]);
        assert_eq!(pcr_list("12,10,10").unwrap(), [10, 12]);
        for bad in ["", "10,", "24", "-1", "10 11", "x"] {
            assert!(pcr_list(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_challenge_rule_is_the_stop_receipts() {
        use attest_envelope::build_bundle;
        let (n1, n2) = ([1u8; 32], [2u8; 32]);
        let one = build_bundle(&[(TAG_VERIFIER_NONCE, &n1)]).unwrap();
        let two = build_bundle(&[(TAG_VERIFIER_NONCE, &n1), (TAG_VERIFIER_NONCE, &n2)]).unwrap();
        assert!(challenge(&one, Some(&n1)).is_ok());
        assert!(challenge(&one, Some(&n2)).unwrap_err().contains("another challenge"));
        assert!(challenge(&[], Some(&n1)).unwrap_err().contains("no nonce"));
        assert!(challenge(&one, None).unwrap_err().contains("give --nonce"));
        assert!(challenge(&[], None).is_ok());
        assert!(challenge(&two, Some(&n1)).unwrap_err().contains("2 nonces"));
        assert!(challenge(&[0, 5, 0], Some(&n1)).is_err(), "a garbled bundle is refused");
    }

    #[test]
    fn another_format_bank_or_index_is_refused() {
        let d = doc(&[0, 1]);
        assert!(reference(&d.replace("reference/2", "reference/9"), None).is_err());
        assert!(reference(&d.replace("\"sha256\"", "\"sha1\""), None).is_err());
        assert!(reference(&d.replace("\"1\":", "\"24\":"), None).is_err());
        assert!(reference(&d.replace("\"1\":", "\"x\":"), None).is_err());
    }
}
