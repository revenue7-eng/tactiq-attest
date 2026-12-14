//! Replay of a ledger against the value the TPM certified (DDR-008
//! decisions 3, 8, 14), and what it says about each journal.
//!
//! Order of the check:
//!
//! 1. Anchors of one journal name strictly increasing `seq` across the
//!    ledger; otherwise the ledger is refused.
//! 2. The ledger is cut at its last `note break`. The anchors after it are
//!    the current segment; they are replayed from the value the break names,
//!    or from `NV_INITIAL` when there is no break.
//! 3. The certified value must equal the replay of the whole segment, or of
//!    the segment without its last anchor (a power cut between ledger and
//!    extend). Any other value refuses the check: nothing is covered.
//! 4. Covered means: an anchor of the current segment whose extend the
//!    certified value includes. The untaken last anchor covers nothing, nor
//!    does any anchor before the last break, nor any note.
//! 5. Per journal, every covered anchor is compared with the journal's line
//!    at its `seq`. The first one that is missing or differs is where the
//!    journal and the TPM part.
//!
//! A pass says: every record up to `covered_through` is the record the TPM
//! sealed. It says nothing of records after that; they are counted, and
//! that is all.


use crate::journal::Journal;
use crate::ledger::{Anchor, Entry, Note};
use crate::hex;
use crate::state::expected;

/// Which replay the certified value equals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvMatch {
    /// Every anchor of the current segment.
    Whole,
    /// All but the last: the ledger has one entry the TPM did not take.
    AllButLast,
}

/// Where a journal and the TPM part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parting {
    /// The TPM holds an anchor for this journal and no journal was given.
    NoJournal { sealed_seq: u64 },
    /// The TPM sealed record `seq`; the journal ends before it (cut,
    /// deleted tail, older copy).
    Missing { seq: u64, journal_last: u64 },
    /// The journal's line at `seq` is not the one the TPM sealed: some
    /// record after `last_good` and at or before `seq` was changed.
    Differs { seq: u64, last_good: Option<u64> },
}

/// What the replay says about one journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalFinding {
    pub name: String,
    /// Records in the journal given, 0 if none was given.
    pub records: u64,
    /// The highest record the TPM's value covers, if any.
    pub covered_through: Option<u64>,
    /// Records after `covered_through`: in the window, not sealed.
    pub after_last_anchor: u64,
    /// The highest record anchored only before the last break, when that is
    /// above `covered_through`: anchored once, proof lost (decision 14).
    pub lost_to_break: Option<u64>,
    /// The first place journal and TPM part. `None` is a pass for this
    /// journal.
    pub parting: Option<Parting>,
}

/// The result of a replay whose value matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub nv_match: NvMatch,
    /// With `AllButLast`: the entry the TPM did not take.
    pub untaken: Option<(String, u64)>,
    /// Breaks in the ledger; only anchors after the last one count.
    pub breaks: usize,
    /// Notes other than breaks, as the service wrote them: its word.
    pub notes: Vec<String>,
    pub journals: Vec<JournalFinding>,
}

impl Verdict {
    /// Every journal matches the TPM where the TPM holds anything, and the
    /// ledger holds no break.
    ///
    /// A break names a value the verifier cannot tie to anything the TPM
    /// held before it: the service writes one after an extend made around
    /// it, but whoever holds the storage can write one too, re-anchor edited
    /// records after it and drop the anchors before it. Coverage after a
    /// break is still reported, from the break's value, but it is never a
    /// pass (DDR-008 decision 14).
    pub fn pass(&self) -> bool {
        self.breaks == 0 && self.journals.iter().all(|j| j.parting.is_none())
    }
}

/// Replay `ledger` against `certified` (the anchor index as the TPM certified
/// it) and compare each named journal. `journals` pairs a name with the
/// journal given under it; a name may appear once.
pub fn replay(ledger: &[Entry], certified: &[u8; 32], journals: &[(&str, &Journal)]) -> Result<Verdict, String> {
    // 1, 2. seq per journal and the current segment: one place decides
    let x = expected(ledger)?;
    let segment: Vec<&Anchor> = ledger[x.segment_from..]
        .iter()
        .filter_map(|e| if let Entry::Anchor(a) = e { Some(a) } else { None })
        .collect();
    let before: Vec<&Anchor> = ledger[..x.segment_from]
        .iter()
        .filter_map(|e| if let Entry::Anchor(a) = e { Some(a) } else { None })
        .collect();

    // 3. the certified value
    let (nv_match, covered): (NvMatch, &[&Anchor]) = if *certified == x.full {
        (NvMatch::Whole, &segment[..])
    } else if x.before_last.is_some_and(|(b, _)| *certified == b) {
        (NvMatch::AllButLast, &segment[..segment.len() - 1])
    } else {
        return Err(format!(
            "mismatch: the TPM holds {}, the ledger replays to {}{}",
            hex(certified),
            hex(&x.full),
            match x.before_last {
                None => String::new(),
                Some((b, _)) => format!(" (or {} without its last anchor)", hex(&b)),
            }
        ));
    };
    let untaken = match nv_match {
        NvMatch::AllButLast => segment.last().map(|a| (a.journal.clone(), a.seq)),
        NvMatch::Whole => None,
    };

    // 4, 5. per journal
    let mut names: Vec<&str> = x.last.keys().map(String::as_str).collect();
    for (n, _) in journals {
        if !names.contains(n) {
            names.push(n);
        }
    }
    names.sort_unstable();
    let mut out = Vec::new();
    for name in names {
        let given: Vec<&Journal> = journals.iter().filter(|(n, _)| *n == name).map(|(_, j)| *j).collect();
        if given.len() > 1 {
            return Err(format!("journal {name} given twice"));
        }
        let journal = given.first().copied();
        let mine: Vec<&&Anchor> = covered.iter().filter(|a| a.journal == name).collect();
        let covered_through = mine.last().map(|a| a.seq);
        let mut parting = None;
        let mut last_good = None;
        for a in &mine {
            match journal {
                None => {
                    parting = Some(Parting::NoJournal { sealed_seq: a.seq });
                    break;
                }
                Some(j) => match j.head_at(a.seq) {
                    None => {
                        parting = Some(Parting::Missing { seq: a.seq, journal_last: j.last_seq() });
                        break;
                    }
                    Some(h) if h != a.head => {
                        parting = Some(Parting::Differs { seq: a.seq, last_good });
                        break;
                    }
                    Some(_) => last_good = Some(a.seq),
                },
            }
        }
        let records = journal.map_or(0, |j| j.last_seq());
        let lost = before.iter().filter(|a| a.journal == name).map(|a| a.seq).max();
        out.push(JournalFinding {
            name: name.to_string(),
            records,
            covered_through,
            after_last_anchor: records.saturating_sub(covered_through.unwrap_or(0)),
            lost_to_break: lost.filter(|&s| covered_through.is_none_or(|c| s > c)),
            parting,
        });
    }

    let notes = ledger
        .iter()
        .filter_map(|e| match e {
            Entry::Note(Note::Said { kind, words }) => Some(format!("{kind} {words}")),
            _ => None,
        })
        .collect();
    Ok(Verdict { nv_match, untaken, breaks: x.breaks, notes, journals: out })
}
