//! The anchor receipt of DDR-008 decision 8 (`TQAR`), without the signatures.
//!
//! A check of the journals is a receipt in the form of the stop receipt
//! (`TQSR`, crate `attest-stop`), in the same container under its own magic:
//!
//! ```text
//! "TQAR" || version=0x01 || len_be32 || msg(93) || len_be32 || quote_attest
//!        || len_be32 || quote_sig || len_be32 || bundle
//! ```
//!
//! The bundle carries exactly three sections:
//!
//! * the anchor state (`0x0007`): the length and SHA-256 of the ledger as the
//!   service read it. The ledger itself travels beside the receipt as a
//!   file: ten years of anchors do not fit a bundle;
//! * the `TPM2_NV_Certify` of the anchor index (`0x0006`), 32 bytes from
//!   offset 0, the value the TPM itself read;
//! * the verifier's nonce (`0x0005`), 16 to 64 bytes. A receipt is always an
//!   answer to a challenge; there is no unchallenged form.
//!
//! Digests both sides compute:
//!
//! * the certify's qualifying data = SHA-256(`"tactiq-anchor/certify/v1\0"`
//!   || anchor state body || nonce): the value the TPM read is tied to this
//!   ledger and this challenge;
//! * the quote's qualifying data = SHA-256(`"tactiq-anchor/quote/v1\0"` ||
//!   msg). Neither an agent envelope (SHA-256 of the message alone) nor a
//!   stop receipt (`tactiq-stop/quote/v1`) can pass as an anchor receipt,
//!   nor the reverse.
//!
//! The message is the 93-byte canonical message of every envelope. Its
//! counter carries the number of `anchor` entries in the ledger.
//!
//! What a valid receipt proves is in `attest-appraise`, which checks the two
//! signatures; this module decides only what the bytes mean.

use sha2::{Digest, Sha256};

use crate::ANCHOR_NV_SIZE;

pub use attest_stop::{check_nonce, parse_nv_certify_info, NvCertify, NvCertifyInfo, Receipt, TpmClock};

pub const RECEIPT_MAGIC: &[u8; 4] = b"TQAR";
pub const STATE_VERSION: u8 = 0x01;
/// version(1) || reserved(3) || ledger_len_be64 || ledger_sha256(32)
pub const STATE_LEN: usize = 1 + 3 + 8 + 32;

/// Body of a `TAG_ANCHOR_STATE` section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorState {
    pub ledger_len: u64,
    pub ledger_sha256: [u8; 32],
}

impl AnchorState {
    pub fn of_ledger(ledger: &[u8]) -> Self {
        AnchorState { ledger_len: ledger.len() as u64, ledger_sha256: Sha256::digest(ledger).into() }
    }

    pub fn encode(&self) -> [u8; STATE_LEN] {
        let mut b = [0u8; STATE_LEN];
        b[0] = STATE_VERSION;
        b[4..12].copy_from_slice(&self.ledger_len.to_be_bytes());
        b[12..].copy_from_slice(&self.ledger_sha256);
        b
    }

    /// Exact: any other length, version or a non-zero reserved byte is
    /// refused, so a later meaning can be given to them without old states
    /// becoming ambiguous.
    pub fn parse(body: &[u8]) -> Result<Self, String> {
        if body.len() != STATE_LEN {
            return Err(format!("anchor state: {} bytes, want {STATE_LEN}", body.len()));
        }
        if body[0] != STATE_VERSION {
            return Err(format!("anchor state: unknown version 0x{:02x}", body[0]));
        }
        if body[1..4] != [0, 0, 0] {
            return Err("anchor state: reserved bytes are not zero".into());
        }
        let mut len = [0u8; 8];
        len.copy_from_slice(&body[4..12]);
        let mut h = [0u8; 32];
        h.copy_from_slice(&body[12..]);
        Ok(AnchorState { ledger_len: u64::from_be_bytes(len), ledger_sha256: h })
    }

    /// Whether `ledger` is the ledger this state names.
    pub fn names(&self, ledger: &[u8]) -> bool {
        *self == AnchorState::of_ledger(ledger)
    }
}

/// Qualifying data of the anchor receipt's quote over its message.
pub fn quote_qualifying(msg: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tactiq-anchor/quote/v1\0");
    h.update(msg);
    h.finalize().into()
}

/// Qualifying data of the certify of the anchor index.
pub fn certify_qualifying(state_body: &[u8], nonce: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tactiq-anchor/certify/v1\0");
    h.update(state_body);
    h.update(nonce);
    h.finalize().into()
}

/// Check that a certify is of the anchor index (by the name computed from
/// its definition), covers its 32 bytes from offset 0 and carries
/// `qualifying`; return the value the TPM read. Used by the service before
/// it hands a receipt out, and by any verifier.
pub fn check_anchor_certify(attest: &[u8], qualifying: &[u8; 32]) -> Result<([u8; 32], TpmClock), String> {
    let i = parse_nv_certify_info(attest)?;
    if i.extra_data != qualifying {
        return Err("nv certify: bound to another ledger or nonce".into());
    }
    if i.index_name != crate::anchor_index_name() {
        return Err("nv certify: certifies another NV index than the anchor index".into());
    }
    if i.offset != 0 || i.contents.len() != ANCHOR_NV_SIZE as usize {
        return Err(format!(
            "nv certify: covers {} bytes at offset {}, want {ANCHOR_NV_SIZE} at 0",
            i.contents.len(),
            i.offset
        ));
    }
    let mut v = [0u8; 32];
    v.copy_from_slice(&i.contents);
    Ok((v, i.clock))
}

/// Number of `anchor` entries a ledger holds: what the receipt's message
/// counter carries.
pub fn anchor_count(entries: &[crate::ledger::Entry]) -> u64 {
    entries.iter().filter(|e| matches!(e, crate::ledger::Entry::Anchor(_))).count() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trip_and_refusals() {
        let s = AnchorState::of_ledger(b"anchor line\n");
        let b = s.encode();
        assert_eq!(AnchorState::parse(&b).unwrap(), s);
        assert!(s.names(b"anchor line\n"));
        assert!(!s.names(b"anchor line\nmore\n"));
        let mut v = b;
        v[0] = 2;
        assert!(AnchorState::parse(&v).is_err());
        let mut v = b;
        v[2] = 1;
        assert!(AnchorState::parse(&v).is_err());
        assert!(AnchorState::parse(&b[..STATE_LEN - 1]).is_err());
    }

    #[test]
    fn domains_are_separated() {
        let m = [7u8; 93];
        assert_ne!(quote_qualifying(&m), attest_stop::stop_quote_qualifying(&m));
        let plain: [u8; 32] = Sha256::digest(m).into();
        assert_ne!(quote_qualifying(&m), plain);
        let st = AnchorState::of_ledger(b"").encode();
        assert_ne!(certify_qualifying(&st, &[1; 16]), attest_stop::certify_qualifying(&st, &[1; 16]));
        assert_ne!(certify_qualifying(&st, &[1; 16]), certify_qualifying(&st, &[2; 16]));
    }

    #[test]
    fn certify_of_the_anchor_index() {
        let qd = [5u8; 32];
        let info = |name: Vec<u8>, extra: Vec<u8>, offset: u16, contents: Vec<u8>| {
            attest_stop::build_nv_certify_info_for_tests(&NvCertifyInfo {
                qualified_signer: vec![0; 34],
                extra_data: extra,
                clock: TpmClock { clock: 1, reset_count: 2, restart_count: 0, safe: true },
                index_name: name,
                offset,
                contents,
            })
        };
        let name = crate::anchor_index_name().to_vec();
        let (v, c) = check_anchor_certify(&info(name.clone(), qd.to_vec(), 0, vec![9; 32]), &qd).unwrap();
        assert_eq!((v, c.reset_count), ([9; 32], 2));
        assert!(check_anchor_certify(&info(name.clone(), vec![6; 32], 0, vec![9; 32]), &qd).is_err());
        let stop = attest_stop::stop_index_name().to_vec();
        assert!(check_anchor_certify(&info(stop, qd.to_vec(), 0, vec![9; 32]), &qd).is_err());
        assert!(check_anchor_certify(&info(name.clone(), qd.to_vec(), 0, vec![9; 8]), &qd).is_err());
        assert!(check_anchor_certify(&info(name, qd.to_vec(), 8, vec![9; 32]), &qd).is_err());
    }

    #[test]
    fn a_stop_receipt_is_not_an_anchor_receipt() {
        let r = Receipt { msg: vec![0; 93], quote_attest: vec![1], quote_sig: vec![2], bundle: vec![3] };
        let tqsr = r.encode().unwrap();
        assert!(Receipt::parse_as(RECEIPT_MAGIC, &tqsr).is_err());
        let tqar = r.encode_as(RECEIPT_MAGIC).unwrap();
        assert!(Receipt::parse(&tqar).is_err());
        assert_eq!(Receipt::parse_as(RECEIPT_MAGIC, &tqar).unwrap(), r);
    }
}
