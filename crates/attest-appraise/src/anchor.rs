//! Check of a journal anchor receipt (`TQAR`, DDR-008 decision 8) away from
//! the device.
//!
//! The question a third party asks: which records of this device's journals
//! does the TPM hold, now, and where do the journals I was given part from
//! it. A receipt that passes answers with two TPM signatures under the
//! device's AK:
//!
//!   * a quote over the boot PCRs whose qualifying data commits to the
//!     receipt's message, and through its `evidence_hash` to the bundle with
//!     the anchor state, the NV certify and the verifier's nonce;
//!   * an `NV_Certify` of the anchor index whose qualifying data commits to
//!     the anchor state (length and SHA-256 of the ledger) and the same
//!     nonce, read by the TPM itself.
//!
//! The nonce makes the answer fresh; the quote names the measured build that
//! answered; the certify gives the anchor index as the TPM holds it. The
//! ledger travels beside the receipt and must be the one the state names.
//! Then the open replay (`attest_anchor::replay`) says, per journal, which
//! records are covered and where journal, ledger and TPM part.
//!
//! The cartridge and model hashes a journal records stay the writer's own
//! word until the quote selection covers the PCR that measures them; this
//! check names the PCRs it was given and no more.
//!
//! Stateless, like the stop receipt: the caller supplies the AK, the device
//! id, the reference PCR composite and the nonce it sent.

use attest_anchor::journal::Journal;
use attest_anchor::ledger::parse_ledger;
use attest_anchor::receipt::{
    anchor_count, certify_qualifying, check_anchor_certify, check_nonce, quote_qualifying, AnchorState, NvCertify,
    Receipt, TpmClock, RECEIPT_MAGIC,
};
use attest_anchor::replay::{replay, Verdict};
use attest_envelope::tpm::Quote;
use attest_envelope::{evidence_digest, parse_bundle, AttestationMessage, DEVICE_ID_LEN, PCR_SELECTION_LEN};
use attest_envelope::{TAG_ANCHOR_STATE, TAG_TPM_NV_CERTIFY, TAG_VERIFIER_NONCE};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};

use crate::AkKey;

/// What the verifier holds before it looks at the receipt.
pub struct AnchorTrust<'a> {
    /// The device's attestation key, registered against its EK.
    pub ak: &'a AkKey,
    /// The device id as the receipt's message carries it (zero-padded).
    pub device_id: [u8; DEVICE_ID_LEN],
    /// The PCR selection the anchor service quotes (`sha256:0,1,8`).
    pub pcr_selection: [u8; PCR_SELECTION_LEN],
    /// SHA-256 of the reference values of those PCRs, concatenated in
    /// selection order.
    pub pcr_composite: [u8; 32],
    /// The nonce the verifier sent. A receipt always answers one.
    pub nonce: &'a [u8],
}

/// A receipt that passed, and what the replay says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorFinding {
    /// The anchor index as the TPM certified it.
    pub certified: [u8; 32],
    /// When the TPM read it, by its own clock. The quote of the same receipt
    /// was made in the same TPM boot.
    pub clock: TpmClock,
    /// `anchor` entries in the ledger the receipt names.
    pub anchors: u64,
    /// Per journal: covered records, records after the last anchor, where
    /// journal, ledger and TPM part. `verdict.pass()` is the answer.
    pub verdict: Verdict,
}

fn verify(vk: &VerifyingKey, signed: &[u8], sig: &[u8], what: &str) -> Result<(), String> {
    let s = Signature::from_der(sig)
        .or_else(|_| Signature::from_slice(sig))
        .map_err(|e| format!("{what}: malformed signature: {e}"))?;
    vk.verify(signed, &s).map_err(|_| format!("{what}: signature does not verify under the AK"))
}

/// Check a receipt, then replay. Nothing the receipt says is compared before
/// the signature over it has verified.
///
/// 1. parse the `TQAR` container and the 93-byte message;
/// 2. quote: parse, verify under the AK;
/// 3. quote `extraData` = SHA-256("tactiq-anchor/quote/v1\0" || msg), so
///    neither an agent envelope nor a stop receipt passes here;
/// 4. one PCR bank, equal to the message's selection, `pcrDigest` equal to
///    the message's `pcr_hash`; both equal to the verifier's own;
/// 5. device id;
/// 6. bundle digest equals `evidence_hash`;
/// 7. bundle: exactly one anchor state, one NV certify, one nonce, nothing
///    else; the nonce is the verifier's;
/// 8. NV certify: verify under the AK; qualifying data over this state and
///    nonce; the anchor index by its computed name; 32 bytes at offset 0;
/// 9. the certify and the quote were made in one TPM boot;
/// 10. the ledger given is the one the state names (length and SHA-256);
///     the message counter equals its number of anchors;
/// 11. replay the ledger and the journals against the certified value.
///
/// Steps 1 to 10 refuse; step 11 reports. A replay whose value matches
/// neither the ledger nor the ledger without its last anchor is refused too:
/// nothing is covered then.
pub fn verify_anchor_receipt(
    receipt: &[u8],
    ledger: &[u8],
    journals: &[(&str, &Journal)],
    t: &AnchorTrust,
) -> Result<AnchorFinding, String> {
    let r = Receipt::parse_as(RECEIPT_MAGIC, receipt)?;
    let msg = AttestationMessage::parse(&r.msg)?;
    let vk = t.ak.verifying_key();

    let q = Quote::parse(&r.quote_attest).map_err(|e| format!("quote: {e}"))?;
    verify(vk, &r.quote_attest, &r.quote_sig, "quote")?;
    if q.extra_data != quote_qualifying(&r.msg).as_slice() {
        return Err("quote: not bound to this receipt's message in the anchor domain".into());
    }
    let mut banks = q.pcr_banks.iter();
    let (alg, bits) = match (q.pcr_banks.count(), banks.next()) {
        (1, Some(b)) => b,
        (n, _) => return Err(format!("quote: covers {n} PCR banks, want exactly 1")),
    };
    if alg != u16::from_be_bytes([msg.pcr_selection[0], msg.pcr_selection[1]]) || bits != &msg.pcr_selection[2..] {
        return Err("quote: PCR selection differs from the message's".into());
    }
    if q.pcr_digest != msg.pcr_hash.as_slice() {
        return Err("quote: pcrDigest differs from the message's pcr_hash".into());
    }
    if msg.pcr_selection != t.pcr_selection {
        return Err("quote: covers other PCRs than the reference".into());
    }
    if msg.pcr_hash != t.pcr_composite {
        return Err("quote: the boot PCRs are not the reference build's".into());
    }
    if msg.device_id != t.device_id {
        return Err(format!(
            "receipt is from device {}, expected {}",
            attest_envelope::device_id_display(&msg.device_id),
            attest_envelope::device_id_display(&t.device_id)
        ));
    }
    if evidence_digest(&r.bundle) != msg.evidence_hash {
        return Err("bundle: does not hash to the signed evidence_hash".into());
    }

    let (mut state, mut cert, mut nonce) = (None, None, None);
    for s in &parse_bundle(&r.bundle)? {
        let slot = match s.tag {
            TAG_ANCHOR_STATE => &mut state,
            TAG_TPM_NV_CERTIFY => &mut cert,
            TAG_VERIFIER_NONCE => &mut nonce,
            other => return Err(format!("bundle: section 0x{other:04x} has no place in an anchor receipt")),
        };
        if slot.replace(s.body).is_some() {
            return Err(format!("bundle: section 0x{:04x} twice", s.tag));
        }
    }
    let state_body = state.ok_or("bundle: no anchor state")?;
    let st = AnchorState::parse(state_body)?;
    let got = nonce.ok_or("nonce: the receipt carries none; it is not an answer to this challenge")?;
    check_nonce(got)?;
    if got != t.nonce {
        return Err("nonce: the receipt answers another challenge".into());
    }

    let c = NvCertify::parse(cert.ok_or("bundle: no NV certify")?)?;
    verify(vk, &c.attest, &c.sig, "nv certify")?;
    let (certified, clock) = check_anchor_certify(&c.attest, &certify_qualifying(state_body, got))?;

    let qc = &q.clock_info;
    if !(clock.reset_count == qc.reset_count && clock.restart_count == qc.restart_count) {
        return Err(format!(
            "receipt: the index was read in one TPM boot (reset {}, restart {}) and the build quoted in another \
             (reset {}, restart {})",
            clock.reset_count, clock.restart_count, qc.reset_count, qc.restart_count
        ));
    }

    if !st.names(ledger) {
        return Err(format!(
            "ledger: {} bytes given, not the {} bytes the receipt names (or another content)",
            ledger.len(),
            st.ledger_len
        ));
    }
    let parsed = parse_ledger(ledger)?;
    let anchors = anchor_count(&parsed.entries);
    if anchors != msg.counter {
        return Err(format!("ledger: {anchors} anchors, the message counter says {}", msg.counter));
    }
    let verdict = replay(&parsed.entries, &certified, journals)?;
    Ok(AnchorFinding { certified, clock, anchors, verdict })
}
