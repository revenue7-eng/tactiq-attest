//! The anchor service's ledger (DDR-008 decisions 3, 14, 15).
//!
//! One entry per line, fields separated by one space, digests in lowercase
//! hex, numbers in canonical decimal, each line ended by `\n`:
//!
//! ```text
//! anchor <bucket> <J> <ctx> <seq> <head> <A> <clock> <reset> <restart>
//! epoch  <J> <value> <clock> <reset> <restart>
//! note   break <observed>
//! note   empty|refused|tpm <words>
//! ```
//!
//! (Shown aligned; on disk there is exactly one space between fields.)
//!
//! * `anchor`: the service extended the index with `A` for journal `J` up to
//!   record `seq`, whose line hashes to `head`, spending a token of `bucket`
//!   (`gateway` for a gateway `call_started` sealed at once, `shared` for
//!   everything else). `A` must follow from `J`, `ctx`, `seq` and `head`, or
//!   the ledger is refused: a verifier does not take `A` on trust. The
//!   bucket is not in `A`; the service needs it to recompute its levels
//!   (decision 15), the verifier does not read it.
//! * `epoch` entries spend from the epoch bucket.
//! * `epoch`: the service granted journal `J` (the gateway) epoch `value` by
//!   incrementing its counter. Not part of the replay.
//! * `note`: something the service saw and wrote down. A note is the
//!   service's word, not evidence; only `break` changes the replay, and only
//!   by taking proof away (decision 14).
//! * `clock`, `reset`, `restart`: `TPM2_ReadClock` when the entry was made,
//!   for the bucket levels of decision 15. The verifier does not use them.
//!
//! A ledger written by a service that lost power mid-line ends in bytes with
//! no `\n`. Those bytes are no entry: the service makes the line durable
//! before it extends (decision 13), so the TPM never took them. They are
//! reported, not parsed.

use crate::{anchor_digest, check_journal_name, hex, parse_dec, parse_hex32};

/// The TPM clock read when an entry was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
}

/// The bucket an anchor's token came from (DDR-008 decision 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Bucket {
    /// A gateway `call_started`, sealed at once.
    Gateway,
    /// Every other anchor.
    Shared,
}

impl Bucket {
    pub fn name(self) -> &'static str {
        match self {
            Bucket::Gateway => "gateway",
            Bucket::Shared => "shared",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "gateway" => Ok(Bucket::Gateway),
            "shared" => Ok(Bucket::Shared),
            _ => Err(format!("unknown bucket {s:?}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub bucket: Bucket,
    pub journal: String,
    pub ctx: [u8; 32],
    pub seq: u64,
    pub head: [u8; 32],
    pub a: [u8; 32],
    pub stamp: Stamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Epoch {
    pub journal: String,
    pub value: u64,
    pub stamp: Stamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// The index held a value the replay did not give: an extend made around
    /// the service. Replay goes on from `observed`.
    Break { observed: [u8; 32] },
    /// `empty`, `refused` or `tpm`, with the service's words.
    Said { kind: String, words: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Anchor(Anchor),
    Epoch(Epoch),
    Note(Note),
}

/// A parsed ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ledger {
    pub entries: Vec<Entry>,
    /// Bytes after the last `\n`: a line the service did not finish.
    pub torn_tail: usize,
}

const NOTE_KINDS: [&str; 3] = ["empty", "refused", "tpm"];

impl Anchor {
    /// The one check that `A` follows from `J`, `ctx`, `seq` and `head`.
    /// Parsing and encoding both call it; nothing else decides it.
    pub fn check(&self) -> Result<(), String> {
        if anchor_digest(&self.journal, &self.ctx, self.seq, &self.head)? != self.a {
            return Err("anchor: A does not follow from J, ctx, seq and head".into());
        }
        Ok(())
    }

    /// Build an anchor entry; `A` is computed here, never passed in.
    pub fn new(bucket: Bucket, journal: &str, ctx: [u8; 32], seq: u64, head: [u8; 32], stamp: Stamp) -> Result<Self, String> {
        let a = anchor_digest(journal, &ctx, seq, &head)?;
        Ok(Anchor { bucket, journal: journal.to_string(), ctx, seq, head, a, stamp })
    }
}

impl Entry {
    /// The line for this entry, without its `\n`.
    pub fn encode(&self) -> Result<String, String> {
        Ok(match self {
            Entry::Anchor(x) => {
                x.check()?;
                format!(
                    "anchor {} {} {} {} {} {} {} {} {}",
                    x.bucket.name(),
                    x.journal,
                    hex(&x.ctx),
                    x.seq,
                    hex(&x.head),
                    hex(&x.a),
                    x.stamp.clock,
                    x.stamp.reset_count,
                    x.stamp.restart_count
                )
            }
            Entry::Epoch(x) => {
                check_journal_name(&x.journal)?;
                format!(
                    "epoch {} {} {} {} {}",
                    x.journal, x.value, x.stamp.clock, x.stamp.reset_count, x.stamp.restart_count
                )
            }
            Entry::Note(Note::Break { observed }) => format!("note break {}", hex(observed)),
            Entry::Note(Note::Said { kind, words }) => {
                if !NOTE_KINDS.contains(&kind.as_str()) {
                    return Err(format!("note: unknown kind {kind:?}"));
                }
                check_words(words)?;
                format!("note {kind} {words}")
            }
        })
    }
}

/// Words of a note: printable ASCII, single spaces, not empty.
fn check_words(w: &str) -> Result<(), String> {
    if w.is_empty() || w.starts_with(' ') || w.ends_with(' ') || w.contains("  ") {
        return Err("note: words must be non-empty, single-spaced".into());
    }
    if !w.bytes().all(|c| (0x20..0x7f).contains(&c)) {
        return Err("note: words must be printable ASCII".into());
    }
    Ok(())
}

fn stamp(f: &[&str]) -> Result<Stamp, String> {
    let n32 = |s: &str| -> Result<u32, String> {
        u32::try_from(parse_dec(s)?).map_err(|_| format!("{s:?} does not fit in 32 bits"))
    };
    Ok(Stamp { clock: parse_dec(f[0])?, reset_count: n32(f[1])?, restart_count: n32(f[2])? })
}

fn parse_line(line: &str) -> Result<Entry, String> {
    let f: Vec<&str> = line.split(' ').collect();
    match f[0] {
        "anchor" => {
            if f.len() != 10 {
                return Err(format!("anchor: {} fields, want 10", f.len()));
            }
            check_journal_name(f[2])?;
            let x = Anchor {
                bucket: Bucket::parse(f[1])?,
                journal: f[2].to_string(),
                ctx: parse_hex32(f[3])?,
                seq: parse_dec(f[4])?,
                head: parse_hex32(f[5])?,
                a: parse_hex32(f[6])?,
                stamp: stamp(&f[7..10])?,
            };
            if x.seq == 0 {
                return Err("anchor: seq 0; journal records start at 1".into());
            }
            x.check()?;
            Ok(Entry::Anchor(x))
        }
        "epoch" => {
            if f.len() != 6 {
                return Err(format!("epoch: {} fields, want 6", f.len()));
            }
            check_journal_name(f[1])?;
            Ok(Entry::Epoch(Epoch { journal: f[1].to_string(), value: parse_dec(f[2])?, stamp: stamp(&f[3..6])? }))
        }
        "note" if f.len() >= 2 && f[1] == "break" => {
            if f.len() != 3 {
                return Err(format!("note break: {} fields, want 3", f.len()));
            }
            Ok(Entry::Note(Note::Break { observed: parse_hex32(f[2])? }))
        }
        "note" => {
            if f.len() < 3 || !NOTE_KINDS.contains(&f[1]) {
                return Err("note: want a known kind and words".into());
            }
            let words = f[2..].join(" ");
            check_words(&words)?;
            Ok(Entry::Note(Note::Said { kind: f[1].to_string(), words }))
        }
        other => Err(format!("unknown entry {other:?}")),
    }
}

/// Parse a whole ledger. Every complete line must be a valid entry and the
/// result must re-encode to the same bytes; an empty line is refused.
pub fn parse_ledger(bytes: &[u8]) -> Result<Ledger, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "ledger: not UTF-8".to_string())?;
    let (complete, torn_tail) = match text.rfind('\n') {
        Some(i) => (&text[..i], text.len() - i - 1),
        None => ("", text.len()),
    };
    let mut entries = Vec::new();
    if text.contains('\n') {
        for (n, line) in complete.split('\n').enumerate() {
            let at = |e: String| format!("ledger line {}: {e}", n + 1);
            if line.is_empty() {
                return Err(at("empty line".into()));
            }
            let e = parse_line(line).map_err(at)?;
            if e.encode().map_err(at)? != line {
                return Err(at("not in canonical form".into()));
            }
            entries.push(e);
        }
    }
    Ok(Ledger { entries, torn_tail })
}
