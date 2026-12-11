//! What a ledger says the anchor index must hold: the one place that
//! decides it. The anchor service calls this at its start, the verifier
//! before it compares a certified value; neither replays a ledger any other
//! way.
//!
//! * Anchors of one journal name strictly increasing `seq` across the whole
//!   ledger, breaks included.
//! * The current segment begins after the last `note break`, from the value
//!   that break names, or from `NV_INITIAL` when there is none.
//! * `full` is the replay of the current segment; `before_last` is the
//!   replay without its last anchor, with that anchor's `A`: what the index
//!   holds if the last extend was not done (DDR-008 decision 3).

use std::collections::BTreeMap;

use crate::ledger::{Entry, Note};
use crate::{extend, NV_INITIAL};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    /// The value the current segment starts from.
    pub start: [u8; 32],
    /// Index of the first entry after the last break (0 without a break).
    pub segment_from: usize,
    pub full: [u8; 32],
    pub before_last: Option<([u8; 32], [u8; 32])>,
    /// Per journal, over the whole ledger: the last anchored `seq` and head.
    pub last: BTreeMap<String, (u64, [u8; 32])>,
    pub breaks: usize,
}

pub fn expected(entries: &[Entry]) -> Result<Expected, String> {
    let mut x = Expected {
        start: NV_INITIAL,
        segment_from: 0,
        full: NV_INITIAL,
        before_last: None,
        last: BTreeMap::new(),
        breaks: 0,
    };
    for (i, e) in entries.iter().enumerate() {
        match e {
            Entry::Anchor(a) => {
                if let Some(&(p, _)) = x.last.get(&a.journal) {
                    if a.seq <= p {
                        return Err(format!("ledger: anchor of {} at seq {} after seq {p}", a.journal, a.seq));
                    }
                }
                x.last.insert(a.journal.clone(), (a.seq, a.head));
                x.before_last = Some((x.full, a.a));
                x.full = extend(&x.full, &a.a);
            }
            Entry::Note(Note::Break { observed }) => {
                x.start = *observed;
                x.full = *observed;
                x.before_last = None;
                x.segment_from = i + 1;
                x.breaks += 1;
            }
            Entry::Epoch(_) | Entry::Note(Note::Said { .. }) => {}
        }
    }
    Ok(x)
}
