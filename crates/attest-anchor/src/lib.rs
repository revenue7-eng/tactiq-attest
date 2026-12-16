//! attest-anchor: the journal anchor of DDR-008, without the TPM.
//!
//! Several journals on a device (the witness, the agent gateway, the agent's
//! memory) keep a hash chain. A chain alone is tamper evidence, not a seal:
//! whoever can write a journal can recompute it. DDR-008 seals the head of
//! each journal in one TPM NV index of type extend. This crate is the part
//! both sides compute the same way and that needs no TPM:
//!
//! * the anchor digest `A` and the extend step (this module);
//! * the anchor service's ledger, line by line (`ledger`);
//! * the rule a witness journal line follows (`journal`);
//! * what a ledger says the index must hold, the one place that decides it
//!   (`state`);
//! * the replay of a ledger against a value the TPM certified, and what it
//!   says per journal (`replay`);
//! * the anchor receipt's format and the digests its signatures cover
//!   (`receipt`).
//!
//! The signatures (the `NV_Certify` and the quote of a receipt) are checked
//! elsewhere, as for the stop receipt: this crate takes the certified NV
//! value as given.
//!
//! What is extended (DDR-008 decision 2)
//! -------------------------------------
//! ```text
//! A  = SHA-256("tactiq-journal-anchor/1" || len(J) || J || ctx || seq_be64 || head)
//! NV = SHA-256(NV || A)
//! ```
//!
//! `J` is the journal's name, 1 to 32 bytes of `a-z`, `0-9`, `_` and `-`;
//! `len(J)` is one byte. `ctx` is 32 bytes the journal binds to (for the
//! witness, the cartridge manifest SHA-256; zeros where there is none).
//! `head` is the SHA-256 of the journal line with number `seq`, the line's
//! bytes without its newline. An extend index that was never written reads as
//! 32 zero bytes before its first extend (`NV_INITIAL`).
//!
//! Index names
//! -----------
//! A verifier computes the names of the anchor index and of the gateway epoch
//! counter from their definitions, as `attest-stop` does for the stop
//! counter, and needs nothing from the device to know them. A certify of an
//! index defined any other way names another index and is refused.

use sha2::{Digest, Sha256};

pub mod journal;
pub mod ledger;
pub mod receipt;
pub mod replay;
pub mod state;

#[cfg(test)]
mod tests;

/// TPM handle of the anchor index (DDR-008 decision 1).
pub const ANCHOR_NV_INDEX: u32 = 0x0150_001A;
/// Its attribute word once written: `TPM_NT_EXTEND`, authwrite, authread,
/// `no_da`, written. Not `orderly`.
pub const ANCHOR_NV_ATTRIBUTES_WRITTEN: u32 = 0x2204_0044;
/// Data size of the anchor index: one SHA-256 digest.
pub const ANCHOR_NV_SIZE: u16 = 32;

/// TPM handle of the gateway epoch counter (DDR-008 decision 11).
pub const GATEWAY_EPOCH_NV_INDEX: u32 = 0x0150_0019;
/// Its attribute word once written: counter, authwrite, authread, `no_da`,
/// written; the stop counter's definition plus `no_da`, not `orderly`
/// (DDR-006).
pub const GATEWAY_EPOCH_NV_ATTRIBUTES_WRITTEN: u32 = 0x2204_0014;

/// Value of the anchor index before its first extend.
pub const NV_INITIAL: [u8; 32] = [0u8; 32];

/// Domain of the anchor digest, exactly as DDR-008 decision 2 writes it.
pub const ANCHOR_DOMAIN: &[u8] = b"tactiq-journal-anchor/1";

/// Longest journal name.
pub const NAME_MAX: usize = 32;

fn nv_name(index: u32, attributes: u32, size: u16) -> [u8; 34] {
    let mut pub_area = Vec::with_capacity(14);
    pub_area.extend_from_slice(&index.to_be_bytes());
    pub_area.extend_from_slice(&0x000Bu16.to_be_bytes()); // nameAlg sha256
    pub_area.extend_from_slice(&attributes.to_be_bytes());
    pub_area.extend_from_slice(&0u16.to_be_bytes()); // empty authPolicy
    pub_area.extend_from_slice(&size.to_be_bytes());
    let mut name = [0u8; 34];
    name[..2].copy_from_slice(&0x000Bu16.to_be_bytes());
    name[2..].copy_from_slice(&Sha256::digest(&pub_area));
    name
}

/// TPM name of the anchor index, from its definition.
pub fn anchor_index_name() -> [u8; 34] {
    nv_name(ANCHOR_NV_INDEX, ANCHOR_NV_ATTRIBUTES_WRITTEN, ANCHOR_NV_SIZE)
}

/// TPM name of the gateway epoch counter, from its definition.
pub fn gateway_epoch_index_name() -> [u8; 34] {
    nv_name(GATEWAY_EPOCH_NV_INDEX, GATEWAY_EPOCH_NV_ATTRIBUTES_WRITTEN, 8)
}

/// A journal name is 1 to 32 bytes of `a-z`, `0-9`, `_`, `-`.
pub fn check_journal_name(j: &str) -> Result<(), String> {
    if j.is_empty() || j.len() > NAME_MAX {
        return Err(format!("journal name of {} bytes, want 1 to {NAME_MAX}", j.len()));
    }
    if !j.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-') {
        return Err(format!("journal name {j:?}: only a-z, 0-9, _ and - are allowed"));
    }
    Ok(())
}

/// The anchor digest `A` of DDR-008 decision 2.
pub fn anchor_digest(j: &str, ctx: &[u8; 32], seq: u64, head: &[u8; 32]) -> Result<[u8; 32], String> {
    check_journal_name(j)?;
    let mut h = Sha256::new();
    h.update(ANCHOR_DOMAIN);
    h.update([j.len() as u8]);
    h.update(j.as_bytes());
    h.update(ctx);
    h.update(seq.to_be_bytes());
    h.update(head);
    Ok(h.finalize().into())
}

/// One `TPM2_NV_Extend` of a SHA-256 extend index, as the TPM computes it.
pub fn extend(nv: &[u8; 32], a: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(nv);
    h.update(a);
    h.finalize().into()
}

/// SHA-256 of one journal line, the bytes without its newline.
pub fn line_hash(line: &[u8]) -> [u8; 32] {
    Sha256::digest(line).into()
}

/// Lowercase hex, the form journals and the ledger write digests in.
pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 0xF) as usize] as char);
    }
    s
}

/// Exactly 64 lowercase hex digits to 32 bytes. Uppercase is refused, so a
/// digest has one written form and a line one encoding.
pub fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return Err(format!("digest of {} hex digits, want 64", b.len()));
    }
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks(2).enumerate() {
        let v = |c: u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(format!("{:?} is not a lowercase hex digit", c as char)),
        };
        out[i] = (v(pair[0])? << 4) | v(pair[1])?;
    }
    Ok(out)
}

/// A decimal number in its one canonical form: digits only, no sign, no
/// leading zero except `0` itself.
pub fn parse_dec(s: &str) -> Result<u64, String> {
    let b = s.as_bytes();
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) || (b.len() > 1 && b[0] == b'0') {
        return Err(format!("{s:?} is not a canonical decimal number"));
    }
    s.parse::<u64>().map_err(|_| format!("{s:?} does not fit in 64 bits"))
}
