//! `tactiq-anchor receipt NONCE OUT`: the anchor receipt of DDR-008
//! decision 8, and beside it the ledger it names.
//!
//! The receipt reads; it writes no NV, cuts no torn tail and takes no lock,
//! so it can run while `serve` runs. To be consistent without the lock it
//! reads the ledger, has the TPM certify the index, and reads the ledger
//! again: the two reads must be equal, or it starts over. A ledger that did
//! not change around the certify is the ledger whose anchors the certified
//! value reflects, give or take the one untaken last entry that decision 3
//! allows and the verifier reports.
//!
//! Files: `OUT` is the receipt, `OUT.ledger` the exact ledger bytes the
//! receipt's anchor state names. Both are written to temporary names and
//! renamed into place, the ledger first.

use std::fs;
use std::path::{Path, PathBuf};

use attest_anchor::ledger::parse_ledger;
use attest_anchor::receipt::{
    anchor_count, certify_qualifying, check_anchor_certify, check_nonce, quote_qualifying, AnchorState, NvCertify,
    Receipt, RECEIPT_MAGIC,
};
use attest_anchor::state::expected;
use attest_envelope::{
    build_bundle, build_canonical, encode_pcr_selection, MSG_LEN, TAG_ANCHOR_STATE, TAG_TPM_NV_CERTIFY,
    TAG_VERIFIER_NONCE,
};

use crate::core::{classify, Seen};

/// The boot measurements the stop service quotes, for the same reason:
/// bootloader (0), the signed device tree with the command line and the
/// dm-verity root hash, which covers this service (1), the kernel (8).
pub const PCR_SPEC: &str = "sha256:0,1,8";
const TRIES: usize = 5;

/// What the receipt command reports beside the files.
pub struct Made {
    pub anchors: u64,
    pub ledger_len: u64,
    pub seen: Seen,
    pub tries: usize,
}

fn read_device_id(keys: &Path) -> Result<String, String> {
    let p = keys.join("device_id");
    let id = fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?.trim().to_string();
    if id.is_empty() || id.len() > attest_envelope::DEVICE_ID_LEN || !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("{}: not a valid device id", p.display()));
    }
    Ok(id)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))
}

pub fn make(nonce: &[u8], out: &Path, ledger_path: &Path, keys: &Path, work: &Path) -> Result<Made, String> {
    check_nonce(nonce)?;
    let device_id = read_device_id(keys)?;
    let (alg, bitmap) = attest_tpm::parse_pcr_spec(PCR_SPEC)?;
    let (ca, cs) = (work.join("certify.attest"), work.join("certify.sig"));
    let (qa, qs) = (work.join("quote.attest"), work.join("quote.sig"));

    for tries in 1..=TRIES {
        let ledger = fs::read(ledger_path).map_err(|e| format!("read {}: {e}", ledger_path.display()))?;
        let state = AnchorState::of_ledger(&ledger).encode();
        let qd = certify_qualifying(&state, nonce);
        attest_tpm::anchor_nv_certify(&qd, &ca, &cs)?;
        let attest = fs::read(&ca).map_err(|e| format!("read certify: {e}"))?;
        let sig = fs::read(&cs).map_err(|e| format!("read certify signature: {e}"))?;
        // Checked here, on the device, before anything is handed out: a
        // certify of another index or for another ledger is no receipt.
        let (value, _) = check_anchor_certify(&attest, &qd)?;
        if fs::read(ledger_path).map_err(|e| format!("read {}: {e}", ledger_path.display()))? != ledger {
            continue; // serve wrote meanwhile; the certify may be of a later value
        }

        let parsed = parse_ledger(&ledger)?;
        let x = expected(&parsed.entries)?;
        let seen = classify(&value, &x.full, x.before_last);
        let cert = NvCertify { attest, sig }.encode()?;
        let bundle = build_bundle(&[(TAG_ANCHOR_STATE, &state), (TAG_TPM_NV_CERTIFY, &cert), (TAG_VERIFIER_NONCE, nonce)])?;
        let pcr_state = attest_tpm::pcr_read(PCR_SPEC, work)?;
        let anchors = anchor_count(&parsed.entries);
        let msg = build_canonical(&device_id, anchors, &encode_pcr_selection(alg, bitmap), &pcr_state, &bundle);
        if msg.len() != MSG_LEN {
            return Err(format!("built {} bytes, expected {MSG_LEN}", msg.len()));
        }
        attest_tpm::quote_qualified(&quote_qualifying(&msg), PCR_SPEC, &qa, &qs)?;
        let quote_attest = fs::read(&qa).map_err(|e| format!("read quote: {e}"))?;
        let quote_sig = fs::read(&qs).map_err(|e| format!("read quote signature: {e}"))?;
        let receipt = Receipt { msg, quote_attest, quote_sig, bundle }.encode_as(RECEIPT_MAGIC)?;

        write_atomic(&PathBuf::from(format!("{}.ledger", out.display())), &ledger)?;
        write_atomic(out, &receipt)?;
        return Ok(Made { anchors, ledger_len: ledger.len() as u64, seen, tries });
    }
    Err(format!("the ledger changed around the certify {TRIES} times running; try again"))
}
