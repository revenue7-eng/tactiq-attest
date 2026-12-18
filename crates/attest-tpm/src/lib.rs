//! TPM access for the TactiQ device binaries (the prover today).
//!
//! This layer shells out to tpm2-tools. That is a deliberate Phase 0 choice,
//! not the end state:
//!
//!   * the command sequence is identical to `attest-core/run.sh`, which is the
//!     sequence already proven end-to-end against the verifier, so the first
//!     agent cannot drift from the harness that validated the protocol;
//!   * it behaves the same against swtpm and against a discrete chip, so the
//!     agent can be finished before the TPM module arrives;
//!   * every TPM call lives here and nowhere else, so replacing it with
//!     tss-esapi later touches one file.
//!
//! Consequence to be honest about: while this layer is in use, the production
//! image must ship tpm2-tools, not just the libtss2 runtime. Swapping to
//! tss-esapi removes that dependency and is the reason this module exists as a
//! seam rather than as calls scattered through main.

use std::path::Path;
use std::process::Command;

/// Persistent handle of the attestation key (AK), DDR-005 decision 4.
///
/// The AK is a non-primary key in the endorsement hierarchy, so it sits above
/// the first 256 handles of the endorsement range, which the TCG registry keeps
/// for primaries such as the EK. Earlier agents persisted their own objects at
/// `0x81010001` (owner primary), `0x81010002` (v1 key) and `0x81010003` (v2 AK
/// under that primary); the first two are EK handles by convention. This agent
/// never reads, writes or evicts any of the three. Removing them from a device
/// is a separate, announced step.
///
/// A handle is never trusted by occupancy: every use of the object here is
/// preceded by `verify_ak`, which compares its name with the one recorded at
/// provisioning.
pub const DEFAULT_AK_HANDLE: &str = "0x81010100";
/// NV index holding the monotonic epoch counter.
///
/// The agent advances it once per start, not once per envelope; the envelope
/// counter is `(epoch << SEQ_BITS) | seq` with `seq` kept in memory (main.rs).
/// Incrementing NV on every cycle wore the chip (2880 writes a day at the 30 s
/// default) without adding anything the TPM vouches for: the quote signs a
/// hash of the message, and the counter inside the message is whatever the
/// agent put there. The only property the NV value provides is that no value
/// is handed out twice across restarts, and one increment per start gives that.
pub const DEFAULT_NV_COUNTER: &str = "0x1500016";

/// NV index of the agent stop counter used by `tactiq-stop`.
///
/// A separate index from the agent's epoch counter: that one counts agent
/// starts (DDR-006), this one counts stop and recovery transitions, and the
/// stop state is its parity (odd = stopped). Mixing the two would let an
/// agent restart flip the stop state.
///
/// Defined `authread|authwrite`, so it is read, certified and incremented
/// with the index's own empty auth: neither the service nor the operator
/// commands need the owner hierarchy at run time. Anyone with TPM access can
/// therefore trip it, which is the intended lockout rule; lifting a stop takes
/// the operator's signed release, not a write to this index.
///
/// Fixed, not configurable: the service and the operator commands are
/// separate processes, and an environment variable that differed between
/// them would let `trip` advance one index while the service reads another.
pub const STOP_NV_COUNTER: &str = "0x1500017";

/// The exact attribute set of both counters (the agent's epoch counter and
/// the stop counter), ignoring TPMA_NV_WRITTEN: counter type, auth write,
/// auth read. Anything else (owner write, orderly, policy write, no-DA,
/// platform-created, ...) is a different index than the one this code was
/// written for, and is refused.
///
/// No owner bits, so that the owner authorization can be set at provisioning
/// and kept off the device: with it set, root can no longer evict the AK,
/// delete or redefine either counter, or move the TPM clock
/// (TPM2_ClockSet, TPM2_ClockRateAdjust).
pub const COUNTER_NV_ATTRIBUTES: u32 = TPM_NT_COUNTER | TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD;
/// The stop counter's attribute set: the same as the epoch counter's.
pub const STOP_NV_ATTRIBUTES: u32 = COUNTER_NV_ATTRIBUTES;
const TPMA_NV_AUTHWRITE: u32 = 1 << 2;
const TPMA_NV_AUTHREAD: u32 = 1 << 18;
/// `tpm2_nvdefine -a` for `COUNTER_NV_ATTRIBUTES`.
const COUNTER_NV_ATTRIBUTES_ARG: &str = "nt=counter|authread|authwrite";
const TPMA_NV_WRITTEN: u32 = 1 << 29;

/// Persistent handle of the AK: `TACTIQ_AK_HANDLE`, default
/// `DEFAULT_AK_HANDLE`. A host TPM may already use the default for something
/// else (another agent, a vendor tool); the handle is configurable so the
/// prover can live next to it. Must be a persistent handle (0x81xxxxxx).
pub fn ak_handle() -> R<String> {
    handle_from_env("TACTIQ_AK_HANDLE", DEFAULT_AK_HANDLE, 0x8100_0000, 0x81FF_FFFF)
}

/// NV index of the epoch counter: `TACTIQ_NV_INDEX`, default
/// `DEFAULT_NV_COUNTER`. Must be an NV index (0x01xxxxxx).
pub fn nv_counter() -> R<String> {
    handle_from_env("TACTIQ_NV_INDEX", DEFAULT_NV_COUNTER, 0x0100_0000, 0x01FF_FFFF)
}

fn handle_from_env(key: &str, default: &str, lo: u32, hi: u32) -> R<String> {
    let v = std::env::var(key).unwrap_or_else(|_| default.to_string());
    parse_handle(&v, lo, hi).map_err(|e| format!("{key}={v}: {e}"))
}

pub fn parse_handle(v: &str, lo: u32, hi: u32) -> R<String> {
    let hex = v
        .strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .ok_or("handle must be hex with 0x prefix")?;
    let n = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
    if n < lo || n > hi {
        return Err(format!("outside 0x{lo:08x}..0x{hi:08x}"));
    }
    Ok(format!("0x{n:x}"))
}

/// Owner hierarchy authorization, for hosts where it is set (a Windows-
/// provisioned TPM, an enterprise server policy). Read from the file named by
/// `TACTIQ_OWNER_AUTH_FILE` as raw bytes and handed to tpm2-tools as
/// `file:<path>`, so the secret never appears in argv or in the environment.
/// Unset means an empty owner auth, as on the bench and on TactiQ OS.
fn owner_auth() -> R<Option<String>> {
    match std::env::var("TACTIQ_OWNER_AUTH_FILE") {
        Err(_) => Ok(None),
        Ok(p) => {
            std::fs::metadata(&p).map_err(|e| format!("TACTIQ_OWNER_AUTH_FILE={p}: {e}"))?;
            Ok(Some(format!("file:{p}")))
        }
    }
}

/// Run a tpm2-tools command authorized by the owner hierarchy, appending
/// `-P file:<path>` when an owner auth is configured.
fn run_owner(args: &[&str]) -> R<Vec<u8>> {
    let auth = owner_auth()?;
    let mut v: Vec<&str> = args.to_vec();
    if let Some(a) = auth.as_deref() {
        v.push("-P");
        v.push(a);
    }
    run(&v).map_err(|e| match auth {
        None if e.contains("auth") || e.contains("0x9a2") || e.contains("0x98e") => format!(
            "{e}\nhint: the owner hierarchy has an authorization on this TPM (a Windows-managed \
             or policy-provisioned TPM); write it as raw bytes to a 0600 file and set \
             TACTIQ_OWNER_AUTH_FILE to its path"
        ),
        _ => e,
    })
}

/// TPMA_NV_ORDERLY (TPM 2.0 Part 2, Table 205, bit 26).
const TPMA_NV_ORDERLY: u32 = 1 << 26;
/// TPMA_NV_TPM_NT field (bits 7:4) and the value for a counter index.
const TPMA_NV_TPM_NT_MASK: u32 = 0xF << 4;
const TPM_NT_COUNTER: u32 = 0x1 << 4;

pub type R<T> = Result<T, String>;

fn run(args: &[&str]) -> R<Vec<u8>> {
    let out = Command::new(args[0])
        .args(&args[1..])
        .output()
        .map_err(|e| format!("{}: {e}", args[0]))?;
    if !out.status.success() {
        return Err(format!(
            "{} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

/// As `run`, with `input` on the tool's standard input.
fn run_stdin(args: &[&str], input: &[u8]) -> R<Vec<u8>> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(args[0])
        .args(&args[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", args[0]))?;
    child.stdin.take().ok_or("no stdin")?.write_all(input).map_err(|e| format!("{}: {e}", args[0]))?;
    let out = child.wait_with_output().map_err(|e| format!("{}: {e}", args[0]))?;
    if !out.status.success() {
        return Err(format!(
            "{} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

/// True when `handle` appears in a `tpm2_getcap handles-*` listing.
///
/// Exact match per line (`- 0x81010100`), case-insensitive, not a substring
/// search over the whole output.
fn listing_has(listing: &str, handle: &str) -> bool {
    listing
        .lines()
        .filter_map(|l| l.trim().strip_prefix("- "))
        .any(|h| h.trim().eq_ignore_ascii_case(handle))
}

/// Whether the persistent handle is occupied. A failed `tpm2_getcap` is an
/// error, not "free": the caller decides on an answer it can trust.
pub fn handle_exists(handle: &str) -> R<bool> {
    let o = run(&["tpm2_getcap", "handles-persistent"])?;
    Ok(listing_has(&String::from_utf8_lossy(&o), handle))
}

/// Whether the NV counter index is defined. Errors as `handle_exists`.
pub fn nv_defined(index: &str) -> R<bool> {
    let o = run(&["tpm2_getcap", "handles-nv-index"])?;
    Ok(listing_has(&String::from_utf8_lossy(&o), index))
}

/// Persistent handle of the storage root key (SRK): the owner-hierarchy
/// primary that keys created at run time are made under, at the handle the
/// TCG provisioning guidance gives it. Persisted while the owner authorization
/// is still known (`close-owner`), so that nothing needs it afterwards.
pub const DEFAULT_SRK_HANDLE: &str = "0x81000001";

/// Persistent handle of the SRK: `TACTIQ_SRK_HANDLE`, default
/// `DEFAULT_SRK_HANDLE`. Must be in the owner persistent range.
pub fn srk_handle() -> R<String> {
    handle_from_env(
        "TACTIQ_SRK_HANDLE",
        DEFAULT_SRK_HANDLE,
        0x8100_0000,
        0x817F_FFFF,
    )
}

const TPMA_OBJECT_FIXED_TPM: u32 = 1 << 1;
const TPMA_OBJECT_FIXED_PARENT: u32 = 1 << 4;
const TPMA_OBJECT_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const TPMA_OBJECT_USER_WITH_AUTH: u32 = 1 << 6;
const TPMA_OBJECT_RESTRICTED: u32 = 1 << 16;
const TPMA_OBJECT_DECRYPT: u32 = 1 << 17;
const TPMA_OBJECT_SIGN: u32 = 1 << 18;
/// What an object at the SRK handle must be: a storage key that cannot leave
/// the TPM, whose children can be created with its own (empty) auth.
const SRK_ATTRIBUTES: u32 = TPMA_OBJECT_FIXED_TPM
    | TPMA_OBJECT_FIXED_PARENT
    | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN
    | TPMA_OBJECT_USER_WITH_AUTH
    | TPMA_OBJECT_RESTRICTED
    | TPMA_OBJECT_DECRYPT;

/// objectAttributes of a `TPM2B_PUBLIC` (size, type, nameAlg, attributes).
fn public_attributes(pub2b: &[u8]) -> R<u32> {
    if pub2b.len() < 10 {
        return Err(format!(
            "TPM2B_PUBLIC of {} bytes is too short",
            pub2b.len()
        ));
    }
    Ok(u32::from_be_bytes([pub2b[6], pub2b[7], pub2b[8], pub2b[9]]))
}

/// Refuse an object at the SRK handle that is not a storage key as above.
pub fn check_srk_attributes(attrs: u32) -> R<()> {
    if attrs & SRK_ATTRIBUTES != SRK_ATTRIBUTES || attrs & TPMA_OBJECT_SIGN != 0 {
        return Err(format!(
            "the object at the SRK handle has attributes 0x{attrs:08x}; a storage root key \
             needs fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, restricted and \
             decrypt, and not sign"
        ));
    }
    Ok(())
}

/// Make sure a storage root key is persisted at `srk_handle()`. Returns true
/// when this call created it. An object already there is kept only if it is
/// a storage key (`check_srk_attributes`); it is never evicted here.
/// Creating it takes the owner authorization, so this runs before
/// `change_hierarchy_auth` closes the owner hierarchy.
pub fn ensure_srk(work: &Path) -> R<bool> {
    let h = srk_handle()?;
    let pubf = work.join("srk.pub").to_string_lossy().to_string();
    if handle_exists(&h)? {
        run(&["tpm2_readpublic", "-c", &h, "-o", &pubf])?;
        let b = std::fs::read(&pubf).map_err(|e| format!("read {pubf}: {e}"))?;
        check_srk_attributes(public_attributes(&b)?)?;
        return Ok(false);
    }
    let ctx = work.join("srk.ctx").to_string_lossy().to_string();
    run_owner(&[
        "tpm2_createprimary",
        "-C",
        "o",
        "-g",
        "sha256",
        "-G",
        "ecc256:aes128cfb",
        "-c",
        &ctx,
    ])?;
    let r = run_owner(&["tpm2_evictcontrol", "-C", "o", "-c", &ctx, &h]);
    let _ = run(&["tpm2_flushcontext", "-t"]);
    r?;
    run(&["tpm2_readpublic", "-c", &h, "-o", &pubf])?;
    let b = std::fs::read(&pubf).map_err(|e| format!("read {pubf}: {e}"))?;
    check_srk_attributes(public_attributes(&b)?)?;
    Ok(true)
}

/// The TPM_PT_PERMANENT flags this code reads: whether each hierarchy has an
/// authorization value set, and whether the lockout hierarchy is locked out.
#[derive(Debug, PartialEq, Eq)]
pub struct Permanent {
    pub owner_auth_set: bool,
    pub endorsement_auth_set: bool,
    pub lockout_auth_set: bool,
    pub in_lockout: bool,
}

/// Read TPM_PT_PERMANENT. Needs no authorization.
pub fn permanent() -> R<Permanent> {
    let o = run(&["tpm2_getcap", "properties-variable"])?;
    parse_permanent(&String::from_utf8_lossy(&o))
}

/// Parse the TPM2_PT_PERMANENT block of `tpm2_getcap properties-variable`.
/// Every flag must be present; a missing one is an error, not "unset".
pub fn parse_permanent(listing: &str) -> R<Permanent> {
    let block: Vec<&str> = listing
        .lines()
        .skip_while(|l| l.trim() != "TPM2_PT_PERMANENT:")
        .skip(1)
        .take_while(|l| l.starts_with(' ') || l.starts_with('\t'))
        .collect();
    let flag = |name: &str| -> R<bool> {
        let v = block
            .iter()
            .find_map(|l| {
                l.trim()
                    .strip_prefix(name)?
                    .trim()
                    .strip_prefix(':')
                    .map(|v| v.trim().to_string())
            })
            .ok_or_else(|| format!("TPM2_PT_PERMANENT has no {name}"))?;
        match v.as_str() {
            "1" => Ok(true),
            "0" => Ok(false),
            _ => Err(format!("TPM2_PT_PERMANENT {name}: {v}")),
        }
    };
    Ok(Permanent {
        owner_auth_set: flag("ownerAuthSet")?,
        endorsement_auth_set: flag("endorsementAuthSet")?,
        lockout_auth_set: flag("lockoutAuthSet")?,
        in_lockout: flag("inLockout")?,
    })
}

/// Dictionary-attack parameters set at provisioning (`close-owner`).
///
/// Failed tries before lockout. The TCG default on the reference Infineon part.
pub const DA_MAX_TRIES: u32 = 32;
/// Seconds after which one failed try is forgotten. The AK and the epoch and
/// stop counters have no `no_da`: a use of any of them followed by a power cut
/// counts as a failed try. At the part's 7200 s those tries outlived the
/// power cuts and the reference board reached lockout with no wrong password
/// ever given (tactiq-os measurements/floor-read-platform-board-20261216.md);
/// in lockout the agent cannot attest and the stop service cannot answer.
/// At 10 s a try is gone before the agent's first use of the next boot. The
/// price: a guess at a DA-protected object every 10 s instead of every 2 h.
/// No object of this code has a guessable authorization (the counters and
/// the AK have none; owner and lockout are 32 random bytes); an object with
/// a short PIN would need this value back up.
pub const DA_RECOVERY_INTERVAL_SECS: u32 = 10;
/// Seconds before the lockout hierarchy takes a try again after a wrong
/// lockout authorization. Kept at the part's value: one guess a day.
pub const DA_LOCKOUT_RECOVERY_SECS: u32 = 86400;

/// The dictionary-attack parameters in force: limit, interval, lockout
/// recovery, and the failed-try counter. Needs no authorization.
pub fn dictionary_lockout_params() -> R<(u32, u32, u32, u32)> {
    let o = run(&["tpm2_getcap", "properties-variable"])?;
    parse_da_params(&String::from_utf8_lossy(&o))
}

/// Parse the four DA values of `tpm2_getcap properties-variable`.
pub fn parse_da_params(listing: &str) -> R<(u32, u32, u32, u32)> {
    let get = |name: &str| -> R<u32> {
        let v = listing
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix(name)?
                    .strip_prefix(':')
                    .map(|v| v.trim().to_string())
            })
            .ok_or_else(|| format!("tpm2_getcap has no {name}"))?;
        let v = v.strip_prefix("0x").map_or_else(
            || v.parse::<u32>().ok(),
            |h| u32::from_str_radix(h, 16).ok(),
        );
        v.ok_or_else(|| format!("tpm2_getcap {name}: not a number"))
    };
    Ok((
        get("TPM2_PT_MAX_AUTH_FAIL")?,
        get("TPM2_PT_LOCKOUT_INTERVAL")?,
        get("TPM2_PT_LOCKOUT_RECOVERY")?,
        get("TPM2_PT_LOCKOUT_COUNTER")?,
    ))
}

/// Set the dictionary-attack parameters to `DA_*` with the lockout
/// authorization in force (`lockout`, None when it is empty), and read them
/// back. A wrong lockout value locks the lockout hierarchy for
/// `DA_LOCKOUT_RECOVERY_SECS`.
pub fn set_dictionary_lockout(lockout: Option<&Path>) -> R<()> {
    let (n, t, l) = (
        DA_MAX_TRIES.to_string(),
        DA_RECOVERY_INTERVAL_SECS.to_string(),
        DA_LOCKOUT_RECOVERY_SECS.to_string(),
    );
    let auth = lockout.map(|p| format!("file:{}", p.display()));
    let mut args = vec!["tpm2_dictionarylockout", "-s", "-n", &n, "-t", &t, "-l", &l];
    if let Some(a) = auth.as_deref() {
        args.push("-p");
        args.push(a);
    }
    run(&args)?;
    let (max, interval, recovery, _) = dictionary_lockout_params()?;
    if (max, interval, recovery)
        != (
            DA_MAX_TRIES,
            DA_RECOVERY_INTERVAL_SECS,
            DA_LOCKOUT_RECOVERY_SECS,
        )
    {
        return Err(format!(
            "dictionary-attack parameters read back as limit {max}, interval {interval} s, \
             recovery {recovery} s; want {DA_MAX_TRIES}, {DA_RECOVERY_INTERVAL_SECS}, {DA_LOCKOUT_RECOVERY_SECS}"
        ));
    }
    Ok(())
}

/// Set a new authorization value on the owner or lockout hierarchy, from
/// files of raw bytes, so that no secret appears in argv. `current` is the
/// file with the value in force, None when it is empty.
pub fn change_hierarchy_auth(hierarchy: &str, current: Option<&Path>, new: &Path) -> R<()> {
    if hierarchy != "owner" && hierarchy != "lockout" {
        return Err(format!(
            "change_hierarchy_auth: {hierarchy} is not owner or lockout"
        ));
    }
    let new = format!("file:{}", new.display());
    let cur = current.map(|p| format!("file:{}", p.display()));
    let mut args = vec!["tpm2_changeauth", "-c", hierarchy];
    if let Some(c) = cur.as_deref() {
        args.push("-p");
        args.push(c);
    }
    args.push(&new);
    run(&args).map(|_| ())
}

/// Whether the owner hierarchy now refuses an empty authorization. The probe
/// is `TPM2_CreatePrimary` with no auth: harmless if it unexpectedly works
/// (a transient object, flushed). Owner authorization failures do not count
/// toward dictionary-attack lockout, so the probe costs nothing. The lockout
/// hierarchy is not probed this way: a failed lockout authorization locks it.
pub fn owner_refuses_empty_auth(work: &Path) -> R<bool> {
    let ctx = work.join("probe.ctx").to_string_lossy().to_string();
    match run(&["tpm2_createprimary", "-C", "o", "-c", &ctx]) {
        Ok(_) => {
            let _ = run(&["tpm2_flushcontext", "-t"]);
            Ok(false)
        }
        Err(e) if e.contains("0x9a2") || e.contains("0x98e") || e.contains("authorization") => {
            Ok(true)
        }
        Err(e) => Err(e),
    }
}

/// Whether the owner hierarchy accepts the value in `auth`: the same probe
/// with that authorization.
pub fn owner_accepts(auth: &Path, work: &Path) -> R<bool> {
    let ctx = work.join("probe.ctx").to_string_lossy().to_string();
    let a = format!("file:{}", auth.display());
    let r = run(&["tpm2_createprimary", "-C", "o", "-P", &a, "-c", &ctx]);
    let _ = run(&["tpm2_flushcontext", "-t"]);
    Ok(r.is_ok())
}

/// Recreate the RSA-2048 EK from the default TCG template into a transient
/// context file (DDR-005 decision 2). It is never persisted.
///
/// Assumes the endorsement hierarchy has an empty authorization, as on the
/// bench. A device whose endorsement auth is set needs it passed here and in
/// the policy session of activation; that is an assumption to record for the
/// release image, not something this function detects.
fn create_ek(work: &Path) -> R<String> {
    let ctx = work.join("ek.ctx").to_string_lossy().to_string();
    let pubf = work.join("ek.pub").to_string_lossy().to_string();
    run(&["tpm2_createek", "-c", &ctx, "-G", "rsa", "-u", &pubf])?;
    let _ = run(&["tpm2_flushcontext", "-t"]);
    Ok(ctx)
}

/// Create the ECDSA P-256 attestation key (AK) under the EK, in the
/// endorsement hierarchy (DDR-005 decision 3), and persist it at `ak_handle()`.
///
/// The caller must have checked that `ak_handle()` is free.
///
/// In the endorsement hierarchy the quote carries `resetCount`,
/// `restartCount` and `firmwareVersion` in the clear; under an owner parent
/// the TPM obfuscates them (DDR-004 boundary D).
///
/// Restricted signing key (DDR-004 decision 7): the TPM will sign with it only
/// structures it produced itself (a quote) or data it hashed and ticketed, and
/// refuses external data that imitates a TPM structure. That refusal is what
/// makes a quote evidence of measured state rather than of whatever the
/// prover assembled. `tpm2_createak` sets the attributes of DDR-004 decision 7
/// and the null symmetric scheme itself (DDR-005 Verification); the registrar
/// checks the result against the DDR-004 decision 4 rule, so a tool version
/// that created something else is caught there, not trusted here.
///
/// The key is deliberately NOT sealed to a PCR policy.
///
/// Sealing would mean a device in an un-enrolled state could not attest at
/// all. The verifier would then observe silence rather than a signed
/// attestation of a state it does not recognise, and `verifier-rats`
/// distinguishes `UnrecognizedState` (device honestly attested something not in
/// the golden set) from `SignatureFail` (forgery) precisely so the consumer can
/// quarantine in one case and alarm in the other. A PCR-sealed key collapses
/// that distinction, and also makes a compromised device indistinguishable from
/// one that is merely powered off. A quote keeps the distinction: it signs the
/// current PCRs whatever they are.
pub fn create_ak(work: &Path) -> R<()> {
    let pubf = work.join("ak.pub");
    let privf = work.join("ak.priv");
    let ctx = work.join("ak.ctx");
    let (pubf, privf, ctx) = (
        pubf.to_string_lossy().to_string(),
        privf.to_string_lossy().to_string(),
        ctx.to_string_lossy().to_string(),
    );
    let ek = create_ek(work)?;
    // Loading a child of the EK needs the EK's policy (PolicySecret on the
    // endorsement hierarchy); tpm2_createak runs that session itself.
    run(&[
        "tpm2_createak", "-C", &ek, "-c", &ctx, "-G", "ecc", "-g", "sha256", "-s", "ecdsa",
        "-u", &pubf, "-r", &privf,
    ])?;
    let _ = run(&["tpm2_flushcontext", "-t"]);
    // Persisting the key means the quote path needs no transient load per
    // cycle: one TPM object, reused for the life of the device.
    let h = ak_handle()?;
    run_owner(&["tpm2_evictcontrol", "-C", "o", "-c", &ctx, &h])?;
    let _ = run(&["tpm2_flushcontext", "-t"]);
    Ok(())
}

/// Write the persisted AK's public area as `TPM2B_PUBLIC`, the form the
/// verifier's `AkKey::from_tpm2b_public` accepts. Not a PEM on purpose: the
/// verifier derives "this is an AK" from the attributes in this structure, and
/// a PEM would drop them.
pub fn read_ak_public(out: &Path) -> R<()> {
    let out = out.to_string_lossy().to_string();
    let h = ak_handle()?;
    run(&["tpm2_readpublic", "-c", &h, "-o", &out])?;
    Ok(())
}

/// Compare two `TPM2B_PUBLIC` areas by TPM name. `recorded` is the public area
/// written at provisioning, `at_handle` the one the TPM reports now.
///
/// Both are parsed (an ECC key with a sha256 name), and the names are computed
/// here rather than taken from tool output.
pub fn same_ak(recorded: &[u8], at_handle: &[u8]) -> R<()> {
    use attest_envelope::tpm::EccPublic;
    let r = EccPublic::parse_tpm2b(recorded)
        .and_then(|p| p.name())
        .map_err(|e| format!("recorded AK public area unusable ({e}); \
                  it was not written by this agent version, re-provision deliberately"))?;
    let akh = ak_handle().unwrap_or_else(|_| DEFAULT_AK_HANDLE.to_string());
    let h = EccPublic::parse_tpm2b(at_handle)
        .and_then(|p| p.name())
        .map_err(|e| format!("object at {akh} is not an ECC AK ({e})"))?;
    if r != h {
        let hex = |n: &[u8]| n.iter().map(|b| format!("{b:02x}")).collect::<String>();
        return Err(format!(
            "object at {akh} has name {}, the recorded AK has {}; refusing to use a key \
             that is not the one provisioned (DDR-005 decision 4)",
            hex(&h),
            hex(&r)
        ));
    }
    Ok(())
}

/// Before any use of the AK: the object at `ak_handle()` must be the AK whose
/// public area was recorded at provisioning (`recorded`, `keys/ak.pub`).
pub fn verify_ak(recorded: &Path, work: &Path) -> R<()> {
    let akh = ak_handle()?;
    if !handle_exists(&akh)? {
        return Err(format!("no object at {akh}; the recorded AK is not in this TPM"));
    }
    let rec = std::fs::read(recorded)
        .map_err(|e| format!("read {}: {e}", recorded.display()))?;
    let cur_path = work.join("ak.handle.pub");
    read_ak_public(&cur_path)?;
    let cur = std::fs::read(&cur_path)
        .map_err(|e| format!("read {}: {e}", cur_path.display()))?;
    same_ak(&rec, &cur)
}

/// Define the monotonic counter. A TPM NV counter can be incremented and read
/// but never set or rolled back, which is what makes freshness work without a
/// nonce, a clock, or a network round trip.
///
/// Defining takes the owner authorization (provisioning); incrementing and
/// reading take only the index's own empty auth (`COUNTER_NV_ATTRIBUTES`).
pub fn nv_define() -> R<()> {
    let nv = nv_counter()?;
    run_owner(&["tpm2_nvdefine", &nv, "-C", "o", "-a", COUNTER_NV_ATTRIBUTES_ARG])?;
    // A freshly defined counter is not readable until first increment.
    run(&["tpm2_nvincrement", &nv, "-C", &nv])?;
    Ok(())
}

/// Refuse a counter index the epoch scheme cannot rely on.
///
/// An orderly counter keeps its value in TPM RAM and flushes it to NV only
/// every TPM2_PT_ORDERLY_COUNT increments or on TPM2_Shutdown. On the bench a
/// freshly defined orderly index went from 8039 back to 256 after a power cut,
/// so an epoch taken from it can repeat, and with it every envelope counter of
/// that epoch. A non-counter index has no monotonic guarantee at all.
pub fn check_counter_attributes(attrs: u32) -> R<()> {
    let nv = nv_counter().unwrap_or_else(|_| DEFAULT_NV_COUNTER.to_string());
    if attrs & TPMA_NV_TPM_NT_MASK != TPM_NT_COUNTER {
        return Err(format!(
            "{nv} is not a counter index (attributes 0x{attrs:08x})"
        ));
    }
    if attrs & TPMA_NV_ORDERLY != 0 {
        return Err(format!(
            "{nv} is orderly (attributes 0x{attrs:08x}): its value can roll \
             back after a power cut, so it cannot carry the epoch. {}",
            recreate_hint(&nv)
        ));
    }
    if attrs & !TPMA_NV_WRITTEN != COUNTER_NV_ATTRIBUTES {
        return Err(format!(
            "{nv} has attributes 0x{attrs:08x}; the epoch counter must be exactly \
             0x{COUNTER_NV_ATTRIBUTES:08x} (counter, authwrite, authread), plus written. \
             An index from before this version is written by the owner. {}",
            recreate_hint(&nv)
        ));
    }
    Ok(())
}

/// How to replace a counter index this code refuses, while the owner
/// authorization is still empty (or with `-P` once it is set).
fn recreate_hint(nv: &str) -> String {
    format!(
        "Recreate it: tpm2_nvundefine {nv} -C o; tpm2_nvdefine {nv} -C o -a \
         \"{COUNTER_NV_ATTRIBUTES_ARG}\"; tpm2_nvincrement {nv} -C {nv}"
    )
}

/// The `value:` of the `attributes:` block in `tpm2_nvreadpublic <index>`
/// output. The hash algorithm block has a `value:` line too, so the search
/// starts after `attributes:`.
fn parse_nv_attributes(listing: &str) -> R<u32> {
    let mut lines = listing.lines().map(str::trim);
    lines
        .by_ref()
        .find(|l| *l == "attributes:")
        .ok_or("no attributes block in tpm2_nvreadpublic output")?;
    for l in lines {
        if let Some(v) = l.strip_prefix("value:") {
            let v = v.trim();
            let hex = v
                .strip_prefix("0x")
                .or_else(|| v.strip_prefix("0X"))
                .ok_or_else(|| format!("attributes value is not hex: {v}"))?;
            return u32::from_str_radix(hex, 16).map_err(|e| format!("attributes value {v}: {e}"));
        }
        if l.ends_with(':') && !l.starts_with("friendly") {
            break;
        }
    }
    Err("no value line in the attributes block".into())
}

/// Check the counter index before an epoch is taken from it.
pub fn verify_counter() -> R<()> {
    let nv = nv_counter()?;
    let o = run(&["tpm2_nvreadpublic", &nv])?;
    check_counter_attributes(parse_nv_attributes(&String::from_utf8_lossy(&o))?)
}

/// Advance the counter and return its new value.
///
/// Increment happens before the read, so the value in the envelope is one the
/// TPM can never produce again. Two cycles cannot share a counter value even if
/// they race.
pub fn nv_increment_and_read(work: &Path) -> R<u64> {
    let nv = nv_counter()?;
    run(&["tpm2_nvincrement", &nv, "-C", &nv])?;
    let f = work.join("counter.bin");
    let fs_ = f.to_string_lossy().to_string();
    run(&["tpm2_nvread", &nv, "-C", &nv, "-o", &fs_])?;
    let raw = std::fs::read(&f).map_err(|e| format!("read counter: {e}"))?;
    if raw.len() != 8 {
        return Err(format!("counter is {} bytes, expected 8", raw.len()));
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&raw);
    Ok(u64::from_be_bytes(b))
}

/// Define the stop counter: a non-orderly counter, defined by the owner,
/// written and read with its own (empty) auth. The first increment makes it
/// readable.
/// Its value after that is chosen by the TPM (the highest value any counter
/// on this TPM has held), so its parity, and with it the initial stop state,
/// is not known in advance: the caller reads it and sets the state it wants.
pub fn stop_nv_define() -> R<()> {
    run_owner(&["tpm2_nvdefine", STOP_NV_COUNTER, "-C", "o", "-a", COUNTER_NV_ATTRIBUTES_ARG])?;
    stop_nv_first_write()
}

/// Check the stop counter's attributes against `STOP_NV_ATTRIBUTES`.
pub fn check_stop_attributes(attrs: u32) -> R<()> {
    if attrs & !TPMA_NV_WRITTEN != STOP_NV_ATTRIBUTES {
        return Err(format!(
            "{STOP_NV_COUNTER} has attributes 0x{attrs:08x}; the stop counter must be exactly \
             0x{STOP_NV_ATTRIBUTES:08x} (counter, authwrite, authread), plus written. \
             An index from before this version is written by the owner. {}",
            recreate_hint(STOP_NV_COUNTER)
        ));
    }
    Ok(())
}

/// Refuse a stop counter that is not exactly the index this code expects.
pub fn verify_stop_counter() -> R<()> {
    check_stop_attributes(stop_nv_attributes()?)
}

/// The stop counter's attribute word as the TPM reports it.
pub fn stop_nv_attributes() -> R<u32> {
    let o = run(&["tpm2_nvreadpublic", STOP_NV_COUNTER])?;
    parse_nv_attributes(&String::from_utf8_lossy(&o))
}

/// Whether the stop counter has been written (incremented) at least once.
/// A counter that was defined but never incremented cannot be read.
pub fn stop_attributes_written(attrs: u32) -> bool {
    attrs & TPMA_NV_WRITTEN != 0
}

/// First increment of a defined but never written stop counter.
pub fn stop_nv_first_write() -> R<()> {
    run(&["tpm2_nvincrement", STOP_NV_COUNTER, "-C", STOP_NV_COUNTER])?;
    Ok(())
}

/// The TPM name of the stop counter (nameAlg || digest of its public area),
/// as `tpm2_nvreadpublic` reports it. A certify names the index it read by
/// this value, so comparing the two catches a certify of some other index.
pub fn stop_nv_name() -> R<Vec<u8>> {
    let o = run(&["tpm2_nvreadpublic", STOP_NV_COUNTER])?;
    parse_nv_name(&String::from_utf8_lossy(&o))
}

/// The `name:` line of `tpm2_nvreadpublic` output, hex-decoded.
pub fn parse_nv_name(listing: &str) -> R<Vec<u8>> {
    let hex = listing
        .lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("name:"))
        .map(str::trim)
        .ok_or("no name line in tpm2_nvreadpublic output")?;
    if hex.is_empty() || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("name is not hex: {hex:?}"));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// TPM2_NV_Read with the index's own authorization and the empty password
/// session (TPM_RS_PW): `size` bytes from offset 0.
fn nv_read_command(index: u32, size: u16) -> Vec<u8> {
    const TPM_ST_SESSIONS: u16 = 0x8002;
    const TPM_CC_NV_READ: u32 = 0x0000_014E;
    const TPM_RS_PW: u32 = 0x4000_0009;
    let mut c = Vec::with_capacity(35);
    c.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    c.extend_from_slice(&35u32.to_be_bytes());
    c.extend_from_slice(&TPM_CC_NV_READ.to_be_bytes());
    c.extend_from_slice(&index.to_be_bytes()); // authHandle: the index itself
    c.extend_from_slice(&index.to_be_bytes()); // nvIndex
    c.extend_from_slice(&9u32.to_be_bytes()); // authorizationSize
    c.extend_from_slice(&TPM_RS_PW.to_be_bytes());
    c.extend_from_slice(&[0, 0]); // nonce: empty
    c.push(0); // sessionAttributes
    c.extend_from_slice(&[0, 0]); // hmac: the empty authValue
    c.extend_from_slice(&size.to_be_bytes());
    c.extend_from_slice(&0u16.to_be_bytes()); // offset
    c
}

/// The data of a TPM2_NV_Read response, held to exactly the shape the
/// password session gives: success, a TPM2B of `size` bytes, and one empty
/// session acknowledgement. Anything else is an error, never data.
fn nv_read_response(r: &[u8], size: u16) -> R<Vec<u8>> {
    let u16_at = |i: usize| u16::from_be_bytes([r[i], r[i + 1]]);
    let u32_at = |i: usize| u32::from_be_bytes([r[i], r[i + 1], r[i + 2], r[i + 3]]);
    if r.len() < 10 {
        return Err(format!("NV_Read response of {} bytes", r.len()));
    }
    if u32_at(2) as usize != r.len() {
        return Err(format!("NV_Read response says {} bytes, has {}", u32_at(2), r.len()));
    }
    if u32_at(6) != 0 {
        return Err(format!("NV_Read refused: TPM response code 0x{:x}", u32_at(6)));
    }
    let n = size as usize;
    // tag, size, rc, parameterSize, TPM2B (2 + n), session ack (5)
    if u16_at(0) != 0x8002 || r.len() != 10 + 4 + 2 + n + 5 {
        return Err(format!("NV_Read response of unexpected shape ({} bytes)", r.len()));
    }
    if u32_at(10) as usize != 2 + n || u16_at(14) != size {
        return Err("NV_Read response carries another size than asked".into());
    }
    let ack = &r[16 + n..];
    if ack != [0, 0, 1, 0, 0] {
        return Err(format!("NV_Read session acknowledgement {}", hex_lower(ack)));
    }
    Ok(r[16..16 + n].to_vec())
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Read the stop counter with the index's own auth: one TPM2_NV_Read through
/// `tpm2_send`, no session. On the reference board (Infineon SLB9670,
/// tpm2-tools 5.8, 18.12.2026) 20 runs of `tpm2_nvread` took 13.0 s and 20
/// runs of this command through `tpm2_send` 0.39 s, and the service reads the
/// counter on every gateway call. The session the tool
/// opens is unsalted and unbound with an empty authValue, so it protected
/// nothing on the bus that this read gives up. The value comes from the
/// tool's standard output, not from a file: a file in a shared directory can
/// be overwritten between the tool writing it and this process reading it.
pub fn stop_nv_read() -> R<u64> {
    let index = u32::from_str_radix(STOP_NV_COUNTER.trim_start_matches("0x"), 16)
        .map_err(|e| format!("{STOP_NV_COUNTER}: {e}"))?;
    let resp = run_stdin(&["tpm2_send"], &nv_read_command(index, 8))?;
    let raw = nv_read_response(&resp, 8)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(&raw);
    Ok(u64::from_be_bytes(b))
}

/// Advance the stop counter by one, with the index's own (empty) auth.
pub fn stop_nv_increment() -> R<()> {
    run(&["tpm2_nvincrement", STOP_NV_COUNTER, "-C", STOP_NV_COUNTER])?;
    Ok(())
}

/// Have the TPM itself sign the stop counter's current value with the AK.
///
/// `TPM2_NV_Certify` reads the index inside the TPM and returns a
/// `TPMS_ATTEST` of type `TPM_ST_ATTEST_NV` carrying the index name, the
/// offset and the bytes read, with `extraData = qualifying`. The value a
/// verifier sees is therefore the TPM's, not whatever the caller claims.
/// `attest` and `sig` should be in a directory private to the caller.
pub fn stop_nv_certify(qualifying: &[u8; 32], attest: &Path, sig: &Path) -> R<()> {
    let nv = STOP_NV_COUNTER;
    let hex: String = qualifying.iter().map(|b| format!("{b:02x}")).collect();
    let (a, s) = (attest.to_string_lossy().to_string(), sig.to_string_lossy().to_string());
    let h = ak_handle()?;
    run(&[
        "tpm2_nvcertify", "-C", &h, "-c", nv, "-g", "sha256", "-s", "ecdsa", "-f", "plain",
        "-q", &hex, "--size", "8", "--offset", "0", "--attestation", &a, "-o", &s, nv,
    ])?;
    Ok(())
}

/// Read the selected PCRs, returning the raw concatenated bank contents.
/// `spec` is a tpm2-tools selection string such as `sha256:0,1,2,3,4,5,6,7`.
///
/// The raw bytes are returned rather than a digest: hashing is done by
/// `attest-core::build_canonical`, so prover and verifier agree on the
/// composite by construction instead of by convention.
pub fn pcr_read(spec: &str, work: &Path) -> R<Vec<u8>> {
    let f = work.join("pcrs.bin");
    let fs_ = f.to_string_lossy().to_string();
    run(&["tpm2_pcrread", spec, "-o", &fs_])?;
    std::fs::read(&f).map_err(|e| format!("read pcrs: {e}"))
}

/// Parse a tpm2-tools PCR selection string into the (alg_id, bitmap) pair the
/// envelope encodes (`attest_envelope::encode_pcr_selection`).
///
/// This is the only place the declared selection is derived from, and it is
/// derived from the very string `pcr_read` hands to `tpm2_pcrread`, so the
/// declared selection and the attested contents cannot diverge
/// (tactiq-attest#1). Agreement by construction, not by convention.
///
/// Fail-closed, each rule tested:
///   * one bank only — the 5-byte selection cannot express a `+` multi-bank list;
///   * a known algorithm (TCG alg ids);
///   * PCR indices 0..=23 (a 3-byte bitmap covers exactly 24 PCRs);
///   * strictly ascending, no duplicates — one set has one canonical spelling.
pub fn parse_pcr_spec(spec: &str) -> R<(u16, [u8; 3])> {
    if spec.contains('+') {
        return Err(format!(
            "pcr spec `{spec}`: multi-bank selection cannot be encoded in the envelope"
        ));
    }
    let (alg, list) = spec
        .split_once(':')
        .ok_or_else(|| format!("pcr spec `{spec}`: expected `<alg>:<pcr,...>`"))?;
    let alg_id: u16 = match alg.trim() {
        "sha1" => 0x0004,
        "sha256" => 0x000B,
        "sha384" => 0x000C,
        "sha512" => 0x000D,
        other => return Err(format!("pcr spec `{spec}`: unknown algorithm `{other}`")),
    };
    let mut bitmap = [0u8; 3];
    let mut last: Option<u8> = None;
    for tok in list.split(',') {
        let tok = tok.trim();
        if tok.is_empty() {
            return Err(format!("pcr spec `{spec}`: empty PCR index"));
        }
        let n: u8 = tok
            .parse()
            .map_err(|_| format!("pcr spec `{spec}`: bad PCR index `{tok}`"))?;
        if n > 23 {
            return Err(format!("pcr spec `{spec}`: PCR {n} out of range 0..=23"));
        }
        if let Some(p) = last {
            if n <= p {
                return Err(format!(
                    "pcr spec `{spec}`: PCR indices must be strictly ascending (got {n} after {p})"
                ));
            }
        }
        bitmap[(n / 8) as usize] |= 1 << (n % 8);
        last = Some(n);
    }
    if last.is_none() {
        return Err(format!("pcr spec `{spec}`: no PCRs selected"));
    }
    Ok((alg_id, bitmap))
}

/// Quote the selected PCRs with the AK, committing to the canonical message.
///
/// `qualifyingData = SHA-256(msg)` (`attest_envelope::tpm::qualifying_data`),
/// so the TPM-signed `TPMS_ATTEST` binds the message and, through it, the
/// counter and the evidence digest. `spec` must be the same string the PCRs
/// were read with; the verifier refuses a quote whose selection or digest
/// differs from the message. `-f plain` keeps the signature format the v1
/// path used (the verifier accepts DER or r||s).
pub fn quote(msg: &[u8], spec: &str, attest: &Path, sig: &Path) -> R<()> {
    let qd = attest_envelope::tpm::qualifying_data(msg)?;
    quote_qualified(&qd, spec, attest, sig)
}

/// Quote with qualifying data the caller computed. For a quote that must not
/// be mistaken for an agent envelope's (the stop service uses its own
/// domain-separated digest of the message).
pub fn quote_qualified(qd: &[u8], spec: &str, attest: &Path, sig: &Path) -> R<()> {
    let hex: String = qd.iter().map(|b| format!("{b:02x}")).collect();
    let (a, s) = (attest.to_string_lossy().to_string(), sig.to_string_lossy().to_string());
    let h = ak_handle()?;
    run(&[
        "tpm2_quote", "-c", &h, "-l", spec, "-q", &hex,
        "-m", &a, "-s", &s, "-g", "sha256", "-f", "plain",
    ])?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Journal anchor (DDR-008): the extend index that holds every anchored
// journal head, the gateway epoch counter, and the TPM clock that times the
// anchor service's buckets. The service holds these; no other caller does.
// ---------------------------------------------------------------------------

/// The FIT rollback floor of the tactiq-os bootloader, defined under the
/// platform hierarchy before this code runs. Not ours: no index here may use
/// this handle (DDR-008 decision 1).
pub const BOOTLOADER_FLOOR_NV: &str = "0x1500018";
/// The anchor index (DDR-008 decision 1).
pub const ANCHOR_NV_INDEX: &str = "0x150001a";
/// The gateway epoch counter (DDR-008 decision 11).
pub const GATEWAY_EPOCH_NV: &str = "0x1500019";

const TPM_NT_EXTEND: u32 = 0x4 << 4;
const TPMA_NV_NO_DA: u32 = 1 << 25;
/// Extend, authwrite, authread, no_da; not orderly. Written is added by the
/// TPM. `no_da`: the auth is empty, so there is nothing to guess, and without
/// it a use followed by a power cut counts as a failed try and a TPM in
/// dictionary-attack lockout refuses the seal.
pub const ANCHOR_NV_ATTRIBUTES: u32 = TPM_NT_EXTEND | TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD | TPMA_NV_NO_DA;
const ANCHOR_NV_ATTRIBUTES_ARG: &str = "nt=extend|authread|authwrite|no_da";
/// The stop counter's definition plus `no_da`, for the same reason.
pub const GATEWAY_EPOCH_NV_ATTRIBUTES: u32 = COUNTER_NV_ATTRIBUTES | TPMA_NV_NO_DA;
const GATEWAY_EPOCH_NV_ATTRIBUTES_ARG: &str = "nt=counter|authread|authwrite|no_da";

/// Attribute word of an NV index as the TPM reports it.
pub fn nv_attributes(index: &str) -> R<u32> {
    let o = run(&["tpm2_nvreadpublic", index])?;
    parse_nv_attributes(&String::from_utf8_lossy(&o))
}

/// The TPM name of an NV index, as `tpm2_nvreadpublic` reports it.
pub fn nv_name(index: &str) -> R<Vec<u8>> {
    let o = run(&["tpm2_nvreadpublic", index])?;
    parse_nv_name(&String::from_utf8_lossy(&o))
}

/// Whether an NV index has been written at least once.
pub fn nv_written(attrs: u32) -> bool {
    attrs & TPMA_NV_WRITTEN != 0
}

/// Refuse an index whose attributes, written aside, are not `want`.
pub fn check_exact_attributes(index: &str, attrs: u32, want: u32) -> R<()> {
    if attrs & !TPMA_NV_WRITTEN != want {
        return Err(format!(
            "{index} has attributes 0x{attrs:08x}; it must be exactly 0x{want:08x}, plus written"
        ));
    }
    Ok(())
}

/// Define the anchor index: SHA-256 extend, 32 bytes, its own empty auth
/// for read and write, by the owner. Needs the owner secret.
pub fn anchor_nv_define() -> R<()> {
    run_owner(&[
        "tpm2_nvdefine", ANCHOR_NV_INDEX, "-C", "o", "-s", "32", "-g", "sha256", "-a", ANCHOR_NV_ATTRIBUTES_ARG,
    ])?;
    Ok(())
}

/// Define the gateway epoch counter, the way the stop counter is defined
/// but with `no_da`, and give it its first increment so it can be read.
pub fn gateway_epoch_nv_define() -> R<()> {
    run_owner(&["tpm2_nvdefine", GATEWAY_EPOCH_NV, "-C", "o", "-a", GATEWAY_EPOCH_NV_ATTRIBUTES_ARG])?;
    run(&["tpm2_nvincrement", GATEWAY_EPOCH_NV, "-C", GATEWAY_EPOCH_NV])?;
    Ok(())
}

/// The anchor index's value. An index never extended reads as 32 zero
/// bytes; the TPM itself refuses to read it, so that case is decided by the
/// written attribute, read first.
pub fn anchor_nv_read() -> R<[u8; 32]> {
    let attrs = nv_attributes(ANCHOR_NV_INDEX)?;
    check_exact_attributes(ANCHOR_NV_INDEX, attrs, ANCHOR_NV_ATTRIBUTES)?;
    if !nv_written(attrs) {
        return Ok([0u8; 32]);
    }
    let raw = run(&["tpm2_nvread", ANCHOR_NV_INDEX, "-C", ANCHOR_NV_INDEX, "--size", "32"])?;
    if raw.len() != 32 {
        return Err(format!("anchor index read returned {} bytes, expected 32", raw.len()));
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(&raw);
    Ok(b)
}

/// Extend the anchor index with `a`, with its own (empty) auth. `work` must
/// be a directory private to the caller: the input goes through a file.
pub fn anchor_nv_extend(a: &[u8; 32], work: &Path) -> R<()> {
    let f = work.join("anchor.in");
    std::fs::write(&f, a).map_err(|e| format!("write {}: {e}", f.display()))?;
    let fs_ = f.to_string_lossy().to_string();
    run(&["tpm2_nvextend", ANCHOR_NV_INDEX, "-C", ANCHOR_NV_INDEX, "-i", &fs_])?;
    Ok(())
}

/// Have the TPM itself sign the anchor index's current value with the AK:
/// `TPM2_NV_Certify` of its 32 bytes from offset 0, `extraData =
/// qualifying`. Reads no NV for writing and writes none. `attest` and `sig`
/// should be in a directory private to the caller.
pub fn anchor_nv_certify(qualifying: &[u8; 32], attest: &Path, sig: &Path) -> R<()> {
    let nv = ANCHOR_NV_INDEX;
    let hex: String = qualifying.iter().map(|b| format!("{b:02x}")).collect();
    let (a, s) = (attest.to_string_lossy().to_string(), sig.to_string_lossy().to_string());
    let h = ak_handle()?;
    run(&[
        "tpm2_nvcertify", "-C", &h, "-c", nv, "-g", "sha256", "-s", "ecdsa", "-f", "plain",
        "-q", &hex, "--size", "32", "--offset", "0", "--attestation", &a, "-o", &s, nv,
    ])?;
    Ok(())
}

/// The gateway epoch counter's value.
pub fn gateway_epoch_read() -> R<u64> {
    let raw = run(&["tpm2_nvread", GATEWAY_EPOCH_NV, "-C", GATEWAY_EPOCH_NV, "--size", "8"])?;
    if raw.len() != 8 {
        return Err(format!("epoch counter read returned {} bytes, expected 8", raw.len()));
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&raw);
    Ok(u64::from_be_bytes(b))
}

/// Advance the gateway epoch counter by one.
pub fn gateway_epoch_increment() -> R<()> {
    run(&["tpm2_nvincrement", GATEWAY_EPOCH_NV, "-C", GATEWAY_EPOCH_NV])?;
    Ok(())
}

/// `TPM2_ReadClock`: (clock in ms, resetCount, restartCount). Writes no NV.
pub fn read_clock() -> R<(u64, u32, u32)> {
    let o = run(&["tpm2_readclock"])?;
    parse_readclock(&String::from_utf8_lossy(&o))
}

/// The `clock_info` block of `tpm2_readclock` output.
pub fn parse_readclock(listing: &str) -> R<(u64, u32, u32)> {
    let mut lines = listing.lines().map(str::trim);
    lines.by_ref().find(|l| *l == "clock_info:").ok_or("no clock_info block in tpm2_readclock output")?;
    let (mut clock, mut reset, mut restart) = (None, None, None);
    for l in lines {
        if let Some(v) = l.strip_prefix("clock:") {
            clock = Some(v.trim().parse::<u64>().map_err(|e| format!("clock {v}: {e}"))?);
        } else if let Some(v) = l.strip_prefix("reset_count:") {
            reset = Some(v.trim().parse::<u32>().map_err(|e| format!("reset_count {v}: {e}"))?);
        } else if let Some(v) = l.strip_prefix("restart_count:") {
            restart = Some(v.trim().parse::<u32>().map_err(|e| format!("restart_count {v}: {e}"))?);
        }
    }
    match (clock, reset, restart) {
        (Some(c), Some(r), Some(s)) => Ok((c, r, s)),
        _ => Err("tpm2_readclock output lacks clock, reset_count or restart_count".into()),
    }
}

#[cfg(test)]
mod anchor_tests {
    use super::*;

    #[test]
    fn da_params_parse() {
        let out = "TPM2_PT_PERMANENT:\n  inLockout: 0\nTPM2_PT_LOCKOUT_COUNTER: 0x4\nTPM2_PT_MAX_AUTH_FAIL: 0x20\nTPM2_PT_LOCKOUT_INTERVAL: 0x1C20\nTPM2_PT_LOCKOUT_RECOVERY: 0x15180\n";
        assert_eq!(parse_da_params(out).unwrap(), (32, 7200, 86400, 4));
        assert!(parse_da_params("TPM2_PT_MAX_AUTH_FAIL: 0x20\n").is_err());
        assert!(parse_da_params(&out.replace("0x1C20", "zz")).is_err());
    }

    #[test]
    fn anchor_attributes_word() {
        // The same word attest-anchor computes its index name from.
        assert_eq!(ANCHOR_NV_ATTRIBUTES | TPMA_NV_WRITTEN, 0x2204_0044);
        assert_eq!(GATEWAY_EPOCH_NV_ATTRIBUTES | TPMA_NV_WRITTEN, 0x2204_0014);
    }

    #[test]
    fn every_index_has_its_own_handle() {
        let all = [DEFAULT_NV_COUNTER, STOP_NV_COUNTER, BOOTLOADER_FLOOR_NV, GATEWAY_EPOCH_NV, ANCHOR_NV_INDEX];
        let handles: std::collections::BTreeSet<u32> =
            all.iter().map(|h| u32::from_str_radix(&h[2..], 16).unwrap()).collect();
        assert_eq!(handles.len(), all.len(), "{all:?}");
    }

    #[test]
    fn readclock_parses() {
        let out = "time: 13673142\nclock_info:\n  clock: 13673142\n  reset_count: 3\n  restart_count: 1\n  safe: yes\n";
        assert_eq!(parse_readclock(out).unwrap(), (13673142, 3, 1));
        assert!(parse_readclock("time: 5\n").is_err());
        assert!(parse_readclock("clock_info:\n  clock: x\n  reset_count: 1\n  restart_count: 0\n").is_err());
    }

    #[test]
    fn exact_attributes() {
        assert!(check_exact_attributes(ANCHOR_NV_INDEX, 0x2204_0044, ANCHOR_NV_ATTRIBUTES).is_ok());
        assert!(check_exact_attributes(ANCHOR_NV_INDEX, 0x0204_0044, ANCHOR_NV_ATTRIBUTES).is_ok());
        // no_da (bit 25) missing: refused
        assert!(check_exact_attributes(ANCHOR_NV_INDEX, 0x2004_0044, ANCHOR_NV_ATTRIBUTES).is_err());
        // orderly (bit 26) added: refused
        assert!(check_exact_attributes(ANCHOR_NV_INDEX, 0x2604_0044, ANCHOR_NV_ATTRIBUTES).is_err());
        // a counter where an extend index is expected: refused
        assert!(check_exact_attributes(ANCHOR_NV_INDEX, 0x2204_0014, ANCHOR_NV_ATTRIBUTES).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::{hex_lower, nv_read_command, nv_read_response};

    // Bytes sent to and received from the reference board's TPM on
    // 18.12.2026 with tpm2_send (stop counter 0x1fd5).
    const BOARD_CMD: &str = "8002000000230000014e01500017015000170000000940000009000000000000080000";
    const BOARD_RESP: &str = "80020000001d000000000000000a00080000000000001fd50000010000";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn nv_read_command_is_the_one_the_board_answered() {
        assert_eq!(hex_lower(&nv_read_command(0x0150_0017, 8)), BOARD_CMD);
    }

    #[test]
    fn nv_read_response_from_the_board() {
        let r = unhex(BOARD_RESP);
        assert_eq!(nv_read_response(&r, 8).unwrap(), 0x1fd5u64.to_be_bytes());
    }

    /// Against a TPM (tests/stop-read/run.sh): the counter value the script
    /// read with tpm2_nvread, or an error when it says the index is gone.
    #[test]
    #[ignore]
    fn stop_nv_read_on_a_tpm() {
        match std::env::var("TACTIQ_EXPECT_STOP").unwrap().as_str() {
            "none" => assert!(super::stop_nv_read().is_err()),
            v => assert_eq!(super::stop_nv_read().unwrap(), u64::from_str_radix(v, 16).unwrap()),
        }
    }

    #[test]
    fn nv_read_response_refusals() {
        let good = unhex(BOARD_RESP);
        // a TPM error code: never data
        let mut e = vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x09, 0x21];
        assert!(nv_read_response(&e, 8).unwrap_err().contains("0x921"));
        // length field disagrees with the bytes
        e = good.clone();
        e.push(0);
        assert!(nv_read_response(&e, 8).is_err());
        // other size than asked
        assert!(nv_read_response(&good, 4).is_err());
        // session acknowledgement not the empty one
        e = good.clone();
        let n = e.len();
        e[n - 3] = 0;
        assert!(nv_read_response(&e, 8).is_err());
        // cut short
        assert!(nv_read_response(&good[..9], 8).is_err());
    }

    use super::{
        check_counter_attributes, check_srk_attributes, listing_has, parse_handle,
        parse_nv_attributes, parse_pcr_spec, parse_permanent, public_attributes, same_ak,
        Permanent,
    };

    const PROPERTIES_VARIABLE: &str = "TPM2_PT_PERMANENT:\n  ownerAuthSet:              1\n  endorsementAuthSet:        0\n  lockoutAuthSet:            1\n  reserved1:                 0\n  disableClear:              1\n  inLockout:                 0\n  tpmGeneratedEPS:           0\n  reserved2:                 0\nTPM2_PT_STARTUP_CLEAR:\n  phEnable:                  0\n";

    #[test]
    fn permanent_flags_are_read_from_their_block() {
        assert_eq!(
            parse_permanent(PROPERTIES_VARIABLE).unwrap(),
            Permanent {
                owner_auth_set: true,
                endorsement_auth_set: false,
                lockout_auth_set: true,
                in_lockout: false
            }
        );
        // a flag missing from the block is an error, not "unset"
        let no_lockout = PROPERTIES_VARIABLE.replace("  lockoutAuthSet:            1\n", "");
        assert!(parse_permanent(&no_lockout).is_err());
        // a flag of the same name in another block is not taken
        let moved = "TPM2_PT_STARTUP_CLEAR:\n  ownerAuthSet: 1\n";
        assert!(parse_permanent(moved).is_err());
        assert!(parse_permanent(
            &PROPERTIES_VARIABLE.replace("inLockout:                 0", "inLockout: x")
        )
        .is_err());
    }

    #[test]
    fn srk_attributes() {
        // fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|restricted|decrypt, as
        // tpm2_createprimary -C o -G ecc256:aes128cfb creates it (0x00030072)
        assert!(check_srk_attributes(0x0003_0072).is_ok());
        // a signing key, a key that can leave the TPM, an unrestricted decrypt key
        assert!(check_srk_attributes(0x0007_0072).is_err());
        assert!(check_srk_attributes(0x0003_0070).is_err());
        assert!(check_srk_attributes(0x0002_0072).is_err());
        let mut pub2b = vec![0u8, 0x5a, 0x00, 0x23, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x72];
        assert_eq!(public_attributes(&pub2b).unwrap(), 0x0003_0072);
        pub2b.truncate(9);
        assert!(public_attributes(&pub2b).is_err());
    }

    #[test]
    fn handle_ranges() {
        assert_eq!(parse_handle("0x81010100", 0x8100_0000, 0x81FF_FFFF).unwrap(), "0x81010100");
        assert_eq!(parse_handle("0X81010200", 0x8100_0000, 0x81FF_FFFF).unwrap(), "0x81010200");
        assert_eq!(parse_handle("0x1500016", 0x0100_0000, 0x01FF_FFFF).unwrap(), "0x1500016");
        // an NV index where a persistent handle is expected, and the reverse
        assert!(parse_handle("0x1500016", 0x8100_0000, 0x81FF_FFFF).is_err());
        assert!(parse_handle("0x81010100", 0x0100_0000, 0x01FF_FFFF).is_err());
        assert!(parse_handle("81010100", 0x8100_0000, 0x81FF_FFFF).is_err());
        assert!(parse_handle("0xzz", 0x8100_0000, 0x81FF_FFFF).is_err());
    }

    fn fixture(name: &str) -> Vec<u8> {
        let p = format!(
            "{}/../attest-appraise/tests/fixtures/swtpm/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    #[test]
    fn counter_without_orderly_is_accepted() {
        // authwrite|nt=0x1|authread|written, as nv_define creates it
        // (tpm2_nvreadpublic on swtpm 0.7.3).
        check_counter_attributes(0x2004_0014).unwrap();
    }

    #[test]
    fn owner_written_counter_is_refused() {
        // nt=counter|ownerread|ownerwrite|written: the index of earlier
        // versions, which needs the owner authorization at every start.
        let e = check_counter_attributes(0x2002_0012).unwrap_err();
        assert!(e.contains("Recreate it"), "{e}");
        // auth bits plus an owner bit is still another index.
        check_counter_attributes(0x2004_0014 | (1 << 1)).unwrap_err();
        check_counter_attributes(0x2004_0014 & !(1 << 18)).unwrap_err();
    }

    #[test]
    fn orderly_counter_is_refused() {
        // The bench index after the orderly experiment.
        let e = check_counter_attributes(0x2402_0012).unwrap_err();
        assert!(e.contains("orderly"), "{e}");
        check_counter_attributes(0x0402_0012).unwrap_err();
    }

    #[test]
    fn non_counter_index_is_refused() {
        // nt=ordinary.
        check_counter_attributes(0x2002_0002).unwrap_err();
    }

    #[test]
    fn attributes_value_is_taken_from_its_own_block() {
        let out = "0x1500016:\n  name: 000b93\n  hash algorithm:\n    friendly: sha256\n    value: 0xB\n  attributes:\n    friendly: ownerwrite|nt=0x1|ownerread|orderly|written\n    value: 0x24020012\n  size: 8\n";
        assert_eq!(parse_nv_attributes(out).unwrap(), 0x2402_0012);
        parse_nv_attributes("0x1500016:\n  size: 8\n").unwrap_err();
    }

    #[test]
    fn listing_match_is_exact_per_line() {
        let l = "- 0x81010001\n- 0x81010100\n";
        assert!(listing_has(l, "0x81010100"));
        assert!(listing_has(l, "0X81010100"));
        assert!(!listing_has(l, "0x8101010"));
        assert!(!listing_has(l, "0x81010003"));
        assert!(!listing_has("", "0x81010100"));
        // a handle inside other text is not a listing entry
        assert!(!listing_has("error near 0x81010100\n", "0x81010100"));
    }

    #[test]
    fn same_public_area_is_the_same_ak() {
        let ak = fixture("ak.pub");
        assert!(same_ak(&ak, &ak).is_ok());
    }

    #[test]
    fn another_key_at_the_handle_is_refused() {
        let err = same_ak(&fixture("ak.pub"), &fixture("not-ak.pub")).unwrap_err();
        assert!(err.contains("refusing"), "{err}");
    }

    #[test]
    fn one_changed_byte_changes_the_name() {
        let ak = fixture("ak.pub");
        let mut other = ak.clone();
        let last = other.len() - 1; // inside unique.y
        other[last] ^= 1;
        assert!(same_ak(&ak, &other).is_err());
    }

    #[test]
    fn a_pem_recorded_by_an_older_agent_is_refused() {
        let pem = b"-----BEGIN PUBLIC KEY-----\n".to_vec();
        let err = same_ak(&pem, &fixture("ak.pub")).unwrap_err();
        assert!(err.contains("re-provision"), "{err}");
    }

    #[test]
    fn default_bank_and_pcrs_0_7() {
        assert_eq!(parse_pcr_spec("sha256:0,1,2,3,4,5,6,7").unwrap(), (0x000B, [0xff, 0x00, 0x00]));
    }

    #[test]
    fn algorithm_ids_follow_tcg_registry() {
        assert_eq!(parse_pcr_spec("sha1:0").unwrap().0, 0x0004);
        assert_eq!(parse_pcr_spec("sha384:0").unwrap().0, 0x000C);
        assert_eq!(parse_pcr_spec("sha512:0").unwrap().0, 0x000D);
    }

    #[test]
    fn bitmap_is_tpm_bit_order_across_all_three_bytes() {
        // PCR n -> byte n/8, bit n%8
        assert_eq!(parse_pcr_spec("sha256:8,15").unwrap().1, [0x00, 0x81, 0x00]);
        assert_eq!(parse_pcr_spec("sha256:16,23").unwrap().1, [0x00, 0x00, 0x81]);
        assert_eq!(parse_pcr_spec("sha256:0,23").unwrap().1, [0x01, 0x00, 0x80]);
    }

    #[test]
    fn rejects_out_of_range_pcr() {
        assert!(parse_pcr_spec("sha256:24").is_err());
        assert!(parse_pcr_spec("sha256:0,99").is_err());
    }

    #[test]
    fn rejects_multi_bank_because_envelope_cannot_encode_it() {
        assert!(parse_pcr_spec("sha1:0,1+sha256:0,1").is_err());
    }

    #[test]
    fn rejects_unknown_algorithm_and_missing_bank() {
        assert!(parse_pcr_spec("md5:0").is_err());
        assert!(parse_pcr_spec("0,1,2").is_err());
    }

    #[test]
    fn rejects_duplicates_and_non_ascending_for_one_canonical_spelling() {
        assert!(parse_pcr_spec("sha256:0,0").is_err());
        assert!(parse_pcr_spec("sha256:1,0").is_err());
    }

    #[test]
    fn rejects_empty_selection_and_empty_index() {
        assert!(parse_pcr_spec("sha256:").is_err());
        assert!(parse_pcr_spec("sha256:0,,1").is_err());
        assert!(parse_pcr_spec("sha256:0,").is_err());
    }
}

#[cfg(test)]
mod stop_tests {
    use super::*;

    #[test]
    fn stop_counter_is_not_the_agent_counter() {
        assert_ne!(STOP_NV_COUNTER, DEFAULT_NV_COUNTER);
        assert_eq!(parse_handle(STOP_NV_COUNTER, 0x0100_0000, 0x01FF_FFFF).unwrap(), STOP_NV_COUNTER);
    }

    #[test]
    fn stop_attributes_must_match_exactly() {
        assert_eq!(STOP_NV_ATTRIBUTES, 0x0004_0014);
        assert!(check_stop_attributes(STOP_NV_ATTRIBUTES).is_ok());
        assert!(check_stop_attributes(STOP_NV_ATTRIBUTES | TPMA_NV_WRITTEN).is_ok());
        assert!(check_stop_attributes(STOP_NV_ATTRIBUTES | TPMA_NV_ORDERLY).is_err());
        assert!(check_stop_attributes(STOP_NV_ATTRIBUTES | (1 << 25)).is_err(), "no_da");
        assert!(check_stop_attributes(STOP_NV_ATTRIBUTES & !TPMA_NV_AUTHREAD).is_err());
        assert!(check_stop_attributes(0).is_err());
        // the owner-written stop counter of earlier versions
        assert!(check_stop_attributes(0x2006_0012).is_err());
    }

    #[test]
    fn nv_name_is_taken_from_its_line() {
        let l = "0x1500017:\n  name: 000b0102ab\n  hash algorithm:\n    friendly: sha256\n    value: 0xB\n";
        assert_eq!(parse_nv_name(l).unwrap(), vec![0x00, 0x0b, 0x01, 0x02, 0xab]);
        assert!(parse_nv_name("0x1500017:\n  name: 0g\n").is_err());
        assert!(parse_nv_name("0x1500017:\n").is_err());
    }
}
