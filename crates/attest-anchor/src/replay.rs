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

use std::collections::BTreeMap;

use crate::journal::Journal;
use crate::ledger::{Anchor, Entry, Note};
use crate::{extend, hex, NV_INITIAL};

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
    /// Every journal matches the TPM where the TPM holds anything.
    pub fn pass(&self) -> bool {
        self.journals.iter().all(|j| j.parting.is_none())
    }
}

/// Replay `ledger` against `certified` (the anchor index as the TPM certified
/// it) and compare each named journal. `journals` pairs a name with the
/// journal given under it; a name may appear once.
pub fn replay(ledger: &[Entry], certified: &[u8; 32], journals: &[(&str, &Journal)]) -> Result<Verdict, String> {
    // 1. strictly increasing seq per journal, over the whole ledger
    let mut last: BTreeMap<&str, u64> = BTreeMap::new();
    for e in ledger {
        if let Entry::Anchor(a) = e {
            if let Some(&p) = last.get(a.journal.as_str()) {
                if a.seq <= p {
                    return Err(format!("ledger: anchor of {} at seq {} after seq {p}", a.journal, a.seq));
                }
            }
            last.insert(&a.journal, a.seq);
        }
    }

    // 2. current segment
    let cut = ledger.iter().rposition(|e| matches!(e, Entry::Note(Note::Break { .. })));
    let (start, segment_from) = match cut {
        Some(i) => match &ledger[i] {
            Entry::Note(Note::Break { observed }) => (*observed, i + 1),
            _ => unreachable!(),
        },
        None => (NV_INITIAL, 0),
    };
    let segment: Vec<&Anchor> = ledger[segment_from..]
        .iter()
        .filter_map(|e| if let Entry::Anchor(a) = e { Some(a) } else { None })
        .collect();
    let before: Vec<&Anchor> = ledger[..segment_from]
        .iter()
        .filter_map(|e| if let Entry::Anchor(a) = e { Some(a) } else { None })
        .collect();

    // 3. the certified value
    let mut v = start;
    let mut all_but_last = start;
    for (i, a) in segment.iter().enumerate() {
        if i + 1 == segment.len() {
            all_but_last = v;
        }
        v = extend(&v, &a.a);
    }
    let (nv_match, covered): (NvMatch, &[&Anchor]) = if *certified == v {
        (NvMatch::Whole, &segment[..])
    } else if !segment.is_empty() && *certified == all_but_last {
        (NvMatch::AllButLast, &segment[..segment.len() - 1])
    } else {
        return Err(format!(
            "mismatch: the TPM holds {}, the ledger replays to {}{}",
            hex(certified),
            hex(&v),
            if segment.is_empty() { String::new() } else { format!(" (or {} without its last anchor)", hex(&all_but_last)) }
        ));
    };
    let untaken = match nv_match {
        NvMatch::AllButLast => segment.last().map(|a| (a.journal.clone(), a.seq)),
        NvMatch::Whole => None,
    };

    // 4, 5. per journal
    let mut names: Vec<&str> = last.keys().copied().collect();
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
    let breaks = ledger.iter().filter(|e| matches!(e, Entry::Note(Note::Break { .. }))).count();
    Ok(Verdict { nv_match, untaken, breaks, notes, journals: out })
}
