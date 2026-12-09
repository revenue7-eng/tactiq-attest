//! The kernel's IMA measurement list, binary form, replayed into the PCRs it
//! extends in the SHA-256 bank: PCR 10 by default, and whatever a `pcr=` rule
//! of the policy names (TactiQ OS puts data reads in 11 and 12).
//!
//! The file is `/sys/kernel/security/ima/binary_runtime_measurements` (template
//! digest SHA-1, 20 bytes) or, on kernels with per-bank lists,
//! `binary_runtime_measurements_sha256` (32 bytes). Each entry, in host byte
//! order (little-endian on every board we ship):
//!
//!     pcr u32 | template digest | name_len u32 | name | data_len u32 | data
//!
//! For the SHA-256 bank the kernel extends the entry's PCR with SHA-256 of `data`,
//! whatever the digest length in the file, and with 32 bytes of 0xFF for a
//! violation, whose digest in the file is all zero. The digest in the file is
//! checked against `data` so a list edited without fixing the digests is
//! refused, but the value extended is computed here, not read.
//!
//! The list keeps growing after a quote. A list copied later is the quoted list
//! plus entries measured since, so the check looks for the prefix whose replay
//! gives the PCR 10 the quote signed; entries after it were measured after the
//! quote and say nothing about the quoted state.

use sha1::Sha1;
use sha2::{Digest, Sha256};

/// The highest PCR index; an entry naming a higher one is not from a TPM 2.0
/// list.
const MAX_PCR: u32 = 23;

/// A list larger than this is not a measurement list of one boot of a device.
pub const MAX_LIST: usize = 64 << 20;
const MAX_FIELD: usize = 1 << 20;

#[derive(Debug)]
pub struct Entry {
    /// The PCR this entry extended.
    pub pcr: u32,
    /// What the kernel extended the PCR with for this entry (SHA-256 bank).
    pub extend: [u8; 32],
    pub name: String,
    pub violation: bool,
    /// The measured file's path, when the template carries one (ima-ng, ima-sig).
    pub path: Option<String>,
}

fn u32le(b: &[u8], at: &mut usize, what: &str) -> Result<u32, String> {
    let s = b.get(*at..*at + 4).ok_or_else(|| format!("entry ends inside {what}"))?;
    *at += 4;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn take<'a>(b: &'a [u8], at: &mut usize, n: usize, what: &str) -> Result<&'a [u8], String> {
    let s = b.get(*at..*at + n).ok_or_else(|| format!("entry ends inside {what}"))?;
    *at += n;
    Ok(s)
}

/// The path field of an ima-ng or ima-sig template: the second length-prefixed
/// field, NUL-terminated.
fn template_path(data: &[u8]) -> Option<String> {
    let mut at = 0;
    let l1 = u32le(data, &mut at, "").ok()? as usize;
    take(data, &mut at, l1, "").ok()?;
    let l2 = u32le(data, &mut at, "").ok()? as usize;
    let p = take(data, &mut at, l2, "").ok()?;
    let p = p.strip_suffix(&[0]).unwrap_or(p);
    String::from_utf8(p.to_vec()).ok()
}

fn parse_with(b: &[u8], dlen: usize) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < b.len() {
        let n = out.len() + 1;
        let ctx = |e: String| format!("IMA list entry {n}: {e}");
        let pcr = u32le(b, &mut at, "pcr").map_err(ctx)?;
        if pcr > MAX_PCR {
            return Err(ctx(format!("PCR {pcr}, out of range")));
        }
        let digest = take(b, &mut at, dlen, "template digest").map_err(ctx)?;
        let nl = u32le(b, &mut at, "name length").map_err(ctx)? as usize;
        if nl == 0 || nl > 255 {
            return Err(ctx(format!("template name of {nl} bytes")));
        }
        let name = take(b, &mut at, nl, "template name").map_err(ctx)?;
        let name = std::str::from_utf8(name)
            .ok()
            .filter(|s| s.bytes().all(|c| c.is_ascii_graphic()))
            .ok_or_else(|| ctx("template name is not printable ASCII".into()))?
            .to_string();
        let dl = u32le(b, &mut at, "data length").map_err(ctx)? as usize;
        if dl > MAX_FIELD {
            return Err(ctx(format!("template data of {dl} bytes")));
        }
        let data = take(b, &mut at, dl, "template data").map_err(ctx)?;
        let violation = digest.iter().all(|&x| x == 0);
        if !violation {
            let ok = match dlen {
                20 => Sha1::digest(data)[..] == *digest,
                _ => Sha256::digest(data)[..] == *digest,
            };
            if !ok {
                return Err(ctx(format!("template digest is not SHA-{} of the template data", if dlen == 20 { 1 } else { 256 })));
            }
        }
        let extend: [u8; 32] = if violation { [0xFF; 32] } else { Sha256::digest(data).into() };
        out.push(Entry { pcr, extend, name, violation, path: template_path(data) });
    }
    Ok(out)
}

/// Parse a binary list. The digest length is not written in the file: the
/// SHA-1 form is tried first, then the SHA-256 form; each checks every
/// digest against its data, so the wrong guess fails rather than misreads.
pub fn parse(b: &[u8]) -> Result<(Vec<Entry>, usize), String> {
    if b.len() > MAX_LIST {
        return Err(format!("IMA list of {} bytes, limit {MAX_LIST}", b.len()));
    }
    if b.is_empty() {
        return Err("IMA list is empty".into());
    }
    match parse_with(b, 20) {
        Ok(v) => Ok((v, 20)),
        Err(e1) => parse_with(b, 32).map(|v| (v, 32)).map_err(|e2| {
            format!("not a binary IMA list with SHA-1 digests ({e1}) nor with SHA-256 digests ({e2})")
        }),
    }
}

/// The values of `pcrs` after each prefix of the list: element k holds them
/// after the first k entries, in the order of `pcrs`, so element 0 is the reset
/// value of each. The kernel appends and extends in one step, so at any moment
/// the PCRs equal the replay of the list as it then stood; entries for PCRs not
/// in `pcrs` move none of them.
pub fn replay(entries: &[Entry], pcrs: &[u32]) -> Vec<Vec<[u8; 32]>> {
    let mut v = Vec::with_capacity(entries.len() + 1);
    let mut cur = vec![[0u8; 32]; pcrs.len()];
    v.push(cur.clone());
    for e in entries {
        if let Some(j) = pcrs.iter().position(|&p| p == e.pcr) {
            let mut h = Sha256::new();
            h.update(cur[j]);
            h.update(e.extend);
            cur[j] = h.finalize().into();
        }
        v.push(cur.clone());
    }
    v
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// One ima-ng entry for `path` with file digest `fd`, as the kernel writes it.
    pub fn ng_entry(path: &str, fd: &[u8; 32], dlen: usize) -> Vec<u8> {
        ng_entry_pcr(10, path, fd, dlen)
    }

    pub fn ng_entry_pcr(pcr: u32, path: &str, fd: &[u8; 32], dlen: usize) -> Vec<u8> {
        let mut f1 = b"sha256:\0".to_vec();
        f1.extend_from_slice(fd);
        let mut f2 = path.as_bytes().to_vec();
        f2.push(0);
        let mut data = Vec::new();
        for f in [&f1, &f2] {
            data.extend_from_slice(&(f.len() as u32).to_le_bytes());
            data.extend_from_slice(f);
        }
        let mut e = pcr.to_le_bytes().to_vec();
        if dlen == 20 {
            e.extend_from_slice(&Sha1::digest(&data));
        } else {
            e.extend_from_slice(&Sha256::digest(&data));
        }
        e.extend_from_slice(&6u32.to_le_bytes());
        e.extend_from_slice(b"ima-ng");
        e.extend_from_slice(&(data.len() as u32).to_le_bytes());
        e.extend_from_slice(&data);
        e
    }

    fn list(dlen: usize) -> Vec<u8> {
        let mut b = ng_entry("boot_aggregate", &[1; 32], dlen);
        b.extend(ng_entry("/opt/tactiq/bin/tactiq-agent", &[2; 32], dlen));
        b
    }

    #[test]
    fn both_digest_forms_parse_and_replay_alike() {
        let (a, la) = parse(&list(20)).unwrap();
        let (b, lb) = parse(&list(32)).unwrap();
        assert_eq!((la, lb), (20, 32));
        assert_eq!(replay(&a, &[10]), replay(&b, &[10]), "the SHA-256 bank does not depend on the file's digest form");
        assert_eq!(a[1].path.as_deref(), Some("/opt/tactiq/bin/tactiq-agent"));
        assert_eq!(replay(&a, &[10]).len(), 3);
        assert_eq!(replay(&a, &[10])[0], vec![[0; 32]]);
    }

    #[test]
    fn an_edited_entry_is_refused() {
        let mut b = list(20);
        let n = b.len();
        b[n - 3] ^= 1; // a byte of the second path
        assert!(parse(&b).unwrap_err().contains("not SHA-1"));
    }

    #[test]
    fn a_violation_extends_ff() {
        let mut b = list(20);
        b[4..24].fill(0);
        let (e, _) = parse(&b).unwrap();
        assert!(e[0].violation);
        assert_eq!(e[0].extend, [0xFF; 32]);
    }

    #[test]
    fn each_pcr_replays_only_its_own_entries() {
        let mut b = ng_entry_pcr(10, "/usr/bin/a", &[1; 32], 20);
        b.extend(ng_entry_pcr(11, "/data/tactiq/vault/x", &[2; 32], 20));
        b.extend(ng_entry_pcr(10, "/usr/bin/b", &[3; 32], 20));
        let (e, _) = parse(&b).unwrap();
        assert_eq!(e.iter().map(|x| x.pcr).collect::<Vec<_>>(), vec![10, 11, 10]);
        let both = replay(&e, &[10, 11]);
        let ten = replay(&e, &[10]);
        let eleven = replay(&e, &[11]);
        for k in 0..=3 {
            assert_eq!(both[k], vec![ten[k][0], eleven[k][0]]);
        }
        assert_eq!(ten[2], ten[1], "an entry for PCR 11 does not move PCR 10");
        assert_eq!(eleven[1], eleven[0], "nor the other way round");
        assert_ne!(eleven[2], eleven[1]);
    }

    #[test]
    fn an_out_of_range_pcr_or_a_cut_list_is_refused() {
        let mut b = list(20);
        b[0] = 24;
        assert!(parse(&b).unwrap_err().contains("PCR 24"));
        let b = list(20);
        assert!(parse(&b[..b.len() - 1]).is_err());
        assert!(parse(&[]).is_err());
    }
}
