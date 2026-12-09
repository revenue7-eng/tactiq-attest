//! The socket protocol and the peer table.
//!
//! One request per connection, one line each way, ASCII:
//!
//! ```text
//! head <ctx> <seq> <head>      a recording journal's head (shared bucket)
//! seal <ctx> <seq> <head>      a gateway call_started, sealed or refused
//! epoch                        a new gateway epoch
//!
//! sealed | queued | epoch <n> | refused <reason>
//! ```
//!
//! The request never names a journal: the service takes the name from the
//! peer table, by the uid on the socket (DDR-008 decision 16).
//!
//! Peer table, one peer per line, `#` starts a comment:
//!
//! ```text
//! <uid> <journal> [seal] [epoch]
//! ```
//!
//! A uid appears once, a journal name once, and at most one peer may seal
//! and at most one may take epochs. uid 0 is refused: on an image where
//! SELinux does not separate them, every root process, the agent's
//! included, would be that journal's writer. Each writer runs as its own
//! user.

use std::collections::BTreeMap;

use attest_anchor::{check_journal_name, parse_dec, parse_hex32};

use crate::core::{Peer, Reply};

pub const LINE_MAX: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Head { ctx: [u8; 32], seq: u64, head: [u8; 32] },
    Seal { ctx: [u8; 32], seq: u64, head: [u8; 32] },
    Epoch,
}

pub fn parse_request(line: &str) -> Result<Request, String> {
    let f: Vec<&str> = line.split(' ').collect();
    match f.as_slice() {
        ["epoch"] => Ok(Request::Epoch),
        [k @ ("head" | "seal"), ctx, seq, head] => {
            let (ctx, seq, head) = (parse_hex32(ctx)?, parse_dec(seq)?, parse_hex32(head)?);
            Ok(if *k == "head" { Request::Head { ctx, seq, head } } else { Request::Seal { ctx, seq, head } })
        }
        _ => Err("want: head|seal <ctx> <seq> <head>, or epoch".into()),
    }
}

pub fn encode_reply(r: &Reply) -> String {
    match r {
        Reply::Sealed => "sealed".into(),
        Reply::Queued => "queued".into(),
        Reply::Epoch(n) => format!("epoch {n}"),
        Reply::Refused(why) => {
            let w: String = why.chars().map(|c| if (' '..='~').contains(&c) { c } else { ' ' }).take(200).collect();
            format!("refused {w}")
        }
    }
}

pub fn parse_peers(text: &str) -> Result<BTreeMap<u32, Peer>, String> {
    let mut out: BTreeMap<u32, Peer> = BTreeMap::new();
    let (mut sealers, mut epochs) = (0, 0);
    for (n, raw) in text.lines().enumerate() {
        let at = |e: String| format!("peers line {}: {e}", n + 1);
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 {
            return Err(at("want <uid> <journal> [seal] [epoch]".into()));
        }
        let uid = u32::try_from(parse_dec(f[0]).map_err(at)?).map_err(|_| at("uid out of range".into()))?;
        if uid == 0 {
            return Err(at("uid 0 is refused: every root process would be this journal's writer".into()));
        }
        check_journal_name(f[1]).map_err(at)?;
        let (mut may_seal, mut may_epoch) = (false, false);
        for flag in &f[2..] {
            match *flag {
                "seal" if !may_seal => may_seal = true,
                "epoch" if !may_epoch => may_epoch = true,
                other => return Err(at(format!("unknown or repeated flag {other:?}"))),
            }
        }
        if out.contains_key(&uid) {
            return Err(at(format!("uid {uid} listed twice")));
        }
        if out.values().any(|p| p.journal == f[1]) {
            return Err(at(format!("journal {} listed twice", f[1])));
        }
        sealers += may_seal as u32;
        epochs += may_epoch as u32;
        if sealers > 1 || epochs > 1 {
            return Err(at("at most one peer may seal and one may take epochs".into()));
        }
        out.insert(uid, Peer { journal: f[1].to_string(), may_seal, may_epoch });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    #[test]
    fn requests() {
        assert_eq!(parse_request("epoch").unwrap(), Request::Epoch);
        assert!(matches!(parse_request(&format!("head {H} 7 {H}")).unwrap(), Request::Head { seq: 7, .. }));
        assert!(matches!(parse_request(&format!("seal {H} 7 {H}")).unwrap(), Request::Seal { seq: 7, .. }));
        // a request that names a journal is not a request
        assert!(parse_request(&format!("head witness {H} 7 {H}")).is_err());
        assert!(parse_request(&format!("head {H} 07 {H}")).is_err());
        assert!(parse_request("epoch now").is_err());
        assert!(parse_request("").is_err());
    }

    #[test]
    fn peers() {
        let p = parse_peers("# who may anchor\n990 witness\n991 gateway seal epoch  # the gateway\n").unwrap();
        assert_eq!(p[&990], Peer { journal: "witness".into(), may_seal: false, may_epoch: false });
        assert!(p[&991].may_seal && p[&991].may_epoch);
        assert!(parse_peers("990 witness\n990 gateway\n").is_err());
        assert!(parse_peers("990 witness\n991 witness\n").is_err());
        assert!(parse_peers("990 witness seal\n991 gateway seal\n").is_err());
        assert!(parse_peers("990 witness sel\n").is_err());
        assert!(parse_peers("990 Witness\n").is_err());
        assert!(parse_peers("990\n").is_err());
        assert!(parse_peers("0 witness\n").unwrap_err().contains("uid 0"));
    }
}
