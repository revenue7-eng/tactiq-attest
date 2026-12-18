//! The rule a journal line follows, for every journal anchored under
//! DDR-008. Written down from the witness (TactiQ Edge,
//! `tactiq_witness_journal`), which writes exactly this; the gateway and the
//! memory journals are to follow the same rule.
//!
//! * A journal is lines ended by `\n`. A line is never empty.
//! * A record is a line that starts with `{"seq":<n>,"prev":"<64 hex>"` and
//!   ends with `}`. Nothing after `prev` is read here.
//! * `seq` is 1 for the first record and one more for each next record.
//! * `prev` is the SHA-256, in lowercase hex, of the previous line without
//!   its newline; 64 zeros for the first record.
//! * A line that does not end with `}` is a torn line: bytes a writer left
//!   when power was cut mid-write. It is no record. It is accepted only when
//!   the line right after it is a record of type `journal_tail_incomplete`
//!   whose `prev` is the hash of the torn bytes; the witness writes exactly
//!   that when it starts again.
//! * Bytes after the last `\n` are a torn tail: the writer has not started
//!   again since. They are reported, not parsed.
//!
//! This is stricter than the witness's own `VerifyChain`, which skips empty
//! lines and accepts a torn line anywhere. A journal that passes that check
//! can fail this one; this one is the rule.
//!
//! The head of a journal at record `seq` is the hash of that record's line.

use crate::{line_hash, parse_dec, parse_hex32};

/// One record: its number and the hash of its line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub head: [u8; 32],
}

/// A journal that follows the rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Journal {
    /// Records in order; `records[i].seq == i + 1`.
    pub records: Vec<Record>,
    /// Torn lines inside the journal, each followed by its tail record.
    pub torn_lines: usize,
    /// Bytes after the last `\n`.
    pub torn_tail: usize,
}

impl Journal {
    /// Number of the last record, 0 for none.
    pub fn last_seq(&self) -> u64 {
        self.records.len() as u64
    }

    /// The head at record `seq`, if the journal has that record.
    pub fn head_at(&self, seq: u64) -> Option<[u8; 32]> {
        if seq == 0 {
            return None;
        }
        // try_from, not `as`: on a 32-bit target (wasm32) `as` drops the
        // high bits, and seq 2^32 + 1 read record 1.
        let i = usize::try_from(seq - 1).ok()?;
        self.records.get(i).map(|r| r.head)
    }
}

const PREFIX: &[u8] = b"{\"seq\":";
const PREV: &[u8] = b",\"prev\":\"";
const TAIL_TYPE: &[u8] = b",\"type\":\"journal_tail_incomplete\",";

/// `seq` and `prev` of a line that ends with `}`.
fn record_head(line: &[u8]) -> Result<(u64, [u8; 32]), String> {
    let rest = line.strip_prefix(PREFIX).ok_or("record does not start with {\"seq\":")?;
    let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    let seq = parse_dec(std::str::from_utf8(&rest[..digits]).map_err(|_| "seq")?)?;
    let rest = rest[digits..].strip_prefix(PREV).ok_or("record: \"prev\" does not follow \"seq\"")?;
    if rest.len() < 65 || rest[64] != b'"' {
        return Err("record: prev is not 64 hex digits in quotes".into());
    }
    let prev = parse_hex32(std::str::from_utf8(&rest[..64]).map_err(|_| "prev")?)?;
    Ok((seq, prev))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Parse a journal by the rule above. The first line that breaks it is the
/// error, with its line number.
pub fn parse_journal(bytes: &[u8]) -> Result<Journal, String> {
    let (complete, torn_tail) = match bytes.iter().rposition(|&c| c == b'\n') {
        Some(i) => (&bytes[..i], bytes.len() - i - 1),
        None => (&bytes[..0], bytes.len()),
    };
    let mut j = Journal { records: Vec::new(), torn_lines: 0, torn_tail };
    if torn_tail == bytes.len() {
        return Ok(j); // no complete line
    }
    let mut prev = [0u8; 32];
    let mut after_torn = false;
    for (n, line) in complete.split(|&c| c == b'\n').enumerate() {
        let at = |e: String| format!("journal line {}: {e}", n + 1);
        if line.is_empty() {
            return Err(at("empty line".into()));
        }
        if line.last() != Some(&b'}') {
            if after_torn {
                return Err(at("a second torn line before any record".into()));
            }
            after_torn = true;
            j.torn_lines += 1;
            prev = line_hash(line);
            continue;
        }
        let (seq, p) = record_head(line).map_err(at)?;
        if p != prev {
            return Err(at(format!("chain broken: prev is not the hash of the line before (seq {seq})")));
        }
        let want = j.last_seq() + 1;
        if seq != want {
            return Err(at(format!("seq {seq}, want {want}")));
        }
        if after_torn && !contains(line, TAIL_TYPE) {
            return Err(at("a torn line is not followed by journal_tail_incomplete".into()));
        }
        after_torn = false;
        prev = line_hash(line);
        j.records.push(Record { seq, head: prev });
    }
    if after_torn {
        return Err("journal: a torn line is the last line, with no journal_tail_incomplete after it".into());
    }
    Ok(j)
}
