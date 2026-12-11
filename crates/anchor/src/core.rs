//! The anchor service without the socket and without the chip (DDR-008).
//!
//! What it does, in the order DDR-008 requires:
//!
//! * At start it reads the whole ledger, cuts a torn tail (bytes after the
//!   last newline were never extended: decision 13), replays the anchors
//!   since the last break to the value the index must hold, and replays
//!   every spend to the level each bucket must have (decision 15).
//! * Before every TPM write it reconciles: it reads the index (no NV write)
//!   and compares it with the ledger. Equal: go on. Equal to the ledger
//!   without its last anchor: power was cut between ledger and extend; the
//!   intent is durable in the ledger, so the service finishes that extend.
//!   Anything else: an extend was made around the service; the service
//!   ledgers a break with the value it read and goes on from it
//!   (decision 14).
//! * An anchor is written to the ledger, made durable, and only then
//!   extended (decisions 3, 13).
//! * `head` spends from the shared bucket and is never refused for want of
//!   a token: with the bucket empty the head waits, and the next token
//!   anchors the latest head of each waiting journal (decision 5).
//! * `seal` spends from the gateway bucket, is confirmed by reading the
//!   index back, and is refused when there is no token or the TPM fails
//!   (decision 12).
//! * `epoch` spends from the epoch bucket and increments the gateway's
//!   counter (decision 11).
//! * A bucket that runs empty is noted in the ledger once, when it runs
//!   empty, not at every refusal.

use std::collections::BTreeMap;

use attest_anchor::ledger::{parse_ledger, Anchor, Bucket as B, Entry, Epoch, Note, Stamp};
use attest_anchor::state::expected;
use attest_anchor::{extend, hex, NV_INITIAL};

use crate::bucket::{self, Bucket};

pub type R<T> = Result<T, String>;

/// The chip, as far as this service uses it.
pub trait AnchorTpm {
    /// The anchor index; 32 zero bytes before its first extend.
    fn nv_read(&self) -> R<[u8; 32]>;
    fn nv_extend(&self, a: &[u8; 32]) -> R<()>;
    fn clock(&self) -> R<Stamp>;
    fn epoch_read(&self) -> R<u64>;
    fn epoch_increment(&self) -> R<()>;
}

/// Where the ledger lives. `append` returns once the line and its newline
/// are durable.
pub trait LedgerStore {
    fn load(&mut self) -> R<Vec<u8>>;
    fn truncate(&mut self, len: u64) -> R<()>;
    fn append(&mut self, line: &str) -> R<()>;
}

/// Who is on the socket, as the peer table names them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub journal: String,
    pub may_seal: bool,
    pub may_epoch: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// The index holds this head now.
    Sealed,
    /// No shared token: the head waits for the next one.
    Queued,
    Refused(String),
    Epoch(u64),
}

/// What the index shows against the ledger. Deciding only: `reconcile`
/// acts on it, `inspect` reports it and acts on nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    InStep,
    /// The ledger's last anchor, by its `A`, was not extended.
    Untaken([u8; 32]),
    /// The index is at its initial value and the ledger expects more.
    Cleared,
    /// A value the ledger does not give: an extend made around the service.
    Foreign([u8; 32]),
}

pub const CLEARED: &str = "the anchor index is at its initial value but the ledger expects more: the index was \
     cleared or defined again; keep this ledger as the record of the earlier period and start a new one";

/// No extend gives 32 zero bytes, so an index at its initial value under a
/// ledger that expects more was cleared or defined again. That is not a
/// break to write and go on from: the history the ledger records is not in
/// this index at all (decision 9). The one exception is a ledger whose only
/// anchor in the segment was never extended.
pub fn classify(nv: &[u8; 32], full: &[u8; 32], before_last: Option<([u8; 32], [u8; 32])>) -> Seen {
    if nv == full {
        return Seen::InStep;
    }
    if let Some((before, a)) = before_last {
        if *nv == before {
            return Seen::Untaken(a);
        }
    }
    if *nv == NV_INITIAL {
        return Seen::Cleared;
    }
    Seen::Foreign(*nv)
}

/// What `check` reports: the ledger as it is on disk and what the index
/// shows against it, without cutting a torn tail, finishing an extend or
/// writing a break. A check run during an inquiry changes no evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspection {
    pub entries: usize,
    pub torn_tail: usize,
    pub expected: [u8; 32],
    pub seen: Seen,
}

pub fn inspect<T: AnchorTpm>(tpm: &T, ledger: &[u8]) -> R<Inspection> {
    let parsed = parse_ledger(ledger)?;
    let x = expected(&parsed.entries)?;
    let nv = tpm.nv_read()?;
    Ok(Inspection {
        entries: parsed.entries.len(),
        torn_tail: parsed.torn_tail,
        expected: x.full,
        seen: classify(&nv, &x.full, x.before_last),
    })
}

/// What reconciling found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reconciled {
    InStep,
    /// The last anchor of the ledger had not been extended; it is now.
    Completed,
    /// An extend made around the service; a break is in the ledger.
    Break([u8; 32]),
}

/// What the start found and did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub entries: usize,
    pub torn_tail_cut: usize,
    pub reconciled: Reconciled,
}

#[derive(Clone, Debug)]
struct Pending {
    ctx: [u8; 32],
    seq: u64,
    head: [u8; 32],
    /// TPM clock when this journal began waiting: the longest waiting is
    /// served first, whatever its name.
    since: u64,
}

pub struct Service<T: AnchorTpm, S: LedgerStore> {
    pub tpm: T,
    pub store: S,
    /// What the index must hold: the replay of the anchors since the last
    /// break, from the break's value.
    full: [u8; 32],
    /// The same without the last anchor, and that anchor's digest: what the
    /// index holds if the last extend was not done.
    before_last: Option<([u8; 32], [u8; 32])>,
    /// Per journal: the last anchored seq and head.
    last: BTreeMap<String, (u64, [u8; 32])>,
    gateway: Bucket,
    shared: Bucket,
    epoch: Bucket,
    empty_noted: [bool; 3],
    pending: BTreeMap<String, Pending>,
}

const GATEWAY_I: usize = 0;
const SHARED_I: usize = 1;
const EPOCH_I: usize = 2;

impl<T: AnchorTpm, S: LedgerStore> Service<T, S> {
    pub fn start(tpm: T, mut store: S) -> R<(Self, Start)> {
        let bytes = store.load()?;
        let parsed = parse_ledger(&bytes)?;
        if parsed.torn_tail > 0 {
            store.truncate((bytes.len() - parsed.torn_tail) as u64)?;
        }
        let x = expected(&parsed.entries)?;
        let mut s = Service {
            tpm,
            store,
            full: x.full,
            before_last: x.before_last,
            last: x.last,
            gateway: Bucket::full(bucket::GATEWAY),
            shared: Bucket::full(bucket::SHARED),
            epoch: Bucket::full(bucket::EPOCH),
            empty_noted: [false; 3],
            pending: BTreeMap::new(),
        };
        // Bucket levels are the service's own business; the verifier does
        // not read them.
        for e in &parsed.entries {
            match e {
                Entry::Anchor(a) => match a.bucket {
                    B::Gateway => s.gateway.replay(a.stamp.clock),
                    B::Shared => s.shared.replay(a.stamp.clock),
                },
                Entry::Epoch(x) => s.epoch.replay(x.stamp.clock),
                Entry::Note(_) => {}
            }
        }
        let reconciled = s.reconcile()?;
        Ok((s, Start { entries: parsed.entries.len(), torn_tail_cut: parsed.torn_tail, reconciled }))
    }

    /// Bring the index and the ledger into step before any TPM write.
    pub fn reconcile(&mut self) -> R<Reconciled> {
        let nv = self.tpm.nv_read()?;
        match classify(&nv, &self.full, self.before_last) {
            Seen::InStep => Ok(Reconciled::InStep),
            Seen::Cleared => Err(CLEARED.into()),
            Seen::Untaken(a) => {
                self.tpm.nv_extend(&a)?;
                if self.tpm.nv_read()? != self.full {
                    return Err("finishing the last ledger anchor did not give the ledger's value".into());
                }
                Ok(Reconciled::Completed)
            }
            Seen::Foreign(nv) => {
                self.store.append(&Entry::Note(Note::Break { observed: nv }).encode()?)?;
                self.full = nv;
                self.before_last = None;
                Ok(Reconciled::Break(nv))
            }
        }
    }

    fn note(&mut self, kind: &str, words: &str) {
        // Best effort: a note explains, it proves nothing; failing to write
        // one must not turn a refusal into something else.
        if let Ok(l) = (Entry::Note(Note::Said { kind: kind.into(), words: words.into() })).encode() {
            let _ = self.store.append(&l);
        }
    }

    fn bucket(&mut self, i: usize) -> &mut Bucket {
        match i {
            GATEWAY_I => &mut self.gateway,
            SHARED_I => &mut self.shared,
            _ => &mut self.epoch,
        }
    }

    /// Take a token from bucket `i`, noting the bucket once when it runs
    /// empty.
    fn take(&mut self, i: usize, now: u64) -> bool {
        if self.bucket(i).take(now) {
            self.empty_noted[i] = false;
            return true;
        }
        if !self.empty_noted[i] {
            self.empty_noted[i] = true;
            let name = ["gateway", "shared", "epoch"][i];
            self.note("empty", name);
        }
        false
    }

    /// `Ok(true)`: this exact head is already anchored, a retry; answer as
    /// before. `Ok(false)`: a new head. Anything else is refused.
    fn check_seq(&self, journal: &str, seq: u64, head: &[u8; 32]) -> R<bool> {
        if seq == 0 {
            return Err("seq 0; records start at 1".into());
        }
        if let Some(&(p, h)) = self.last.get(journal) {
            if seq == p && *head == h {
                return Ok(true);
            }
            if seq <= p {
                return Err(format!("seq {seq} is not after the last anchored seq {p}"));
            }
        }
        Ok(false)
    }

    /// Ledger first, then the TPM (decisions 3, 13). On a TPM failure the
    /// ledger already holds the anchor; the next reconcile finishes it.
    fn anchor(&mut self, b: B, journal: &str, p: &Pending, stamp: Stamp) -> R<()> {
        let a = Anchor::new(b, journal, p.ctx, p.seq, p.head, stamp)?;
        self.store.append(&Entry::Anchor(a.clone()).encode()?)?;
        self.last.insert(journal.to_string(), (p.seq, p.head));
        self.before_last = Some((self.full, a.a));
        self.full = extend(&self.full, &a.a);
        self.tpm.nv_extend(&a.a)
    }

    fn tpm_failed(&mut self, what: &str, e: &str) -> Reply {
        let words: String = e.chars().filter(|c| (' '..='~').contains(c)).take(120).collect();
        let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
        self.note("tpm", &format!("{what} {}", if words.is_empty() { "failed".into() } else { words }));
        Reply::Refused(format!("tpm: {e}"))
    }

    /// A recording journal's head (decision 5, shared bucket).
    pub fn head(&mut self, peer: &Peer, ctx: [u8; 32], seq: u64, head: [u8; 32]) -> Reply {
        // A refused head is answered, not noted: a writer repeating a bad
        // seq must not grow the ledger without bound.
        match self.check_seq(&peer.journal, seq, &head) {
            Ok(true) => return Reply::Sealed,
            Ok(false) => {}
            Err(e) => return Reply::Refused(e),
        }
        let mut since = None;
        if let Some(q) = self.pending.get(&peer.journal) {
            if seq == q.seq && head == q.head {
                return Reply::Queued; // a retry of what already waits
            }
            if seq <= q.seq {
                return Reply::Refused(format!("seq {seq} is not after the waiting seq {}", q.seq));
            }
            since = Some(q.since);
        }
        let stamp = match self.tpm.clock() {
            Ok(s) => s,
            Err(e) => return self.tpm_failed("clock", &e),
        };
        let p = Pending { ctx, seq, head, since: since.unwrap_or(stamp.clock) };
        if !self.take(SHARED_I, stamp.clock) {
            self.pending.insert(peer.journal.clone(), p);
            return Reply::Queued;
        }
        self.pending.remove(&peer.journal);
        if let Err(e) = self.reconcile() {
            return self.tpm_failed("read", &e);
        }
        match self.anchor(B::Shared, &peer.journal, &p, stamp) {
            Ok(()) => Reply::Sealed,
            Err(e) => self.tpm_failed("extend", &e),
        }
    }

    /// A gateway `call_started`, sealed at once or refused (decision 12).
    pub fn seal(&mut self, peer: &Peer, ctx: [u8; 32], seq: u64, head: [u8; 32]) -> Reply {
        if !peer.may_seal {
            return Reply::Refused(format!("{} may not seal", peer.journal));
        }
        match self.check_seq(&peer.journal, seq, &head) {
            // A retry: sealed if the index holds the ledger, after finishing
            // an untaken last anchor if that is what is missing.
            Ok(true) => {
                return match self.reconcile() {
                    Ok(Reconciled::InStep | Reconciled::Completed) => Reply::Sealed,
                    Ok(Reconciled::Break(_)) => Reply::Refused("the index was extended around the service".into()),
                    Err(e) => self.tpm_failed("read", &e),
                }
            }
            Ok(false) => {}
            Err(e) => return Reply::Refused(e),
        }
        let stamp = match self.tpm.clock() {
            Ok(s) => s,
            Err(e) => return self.tpm_failed("clock", &e),
        };
        if !self.take(GATEWAY_I, stamp.clock) {
            return Reply::Refused("no token in the gateway bucket".into());
        }
        if let Err(e) = self.reconcile() {
            return self.tpm_failed("read", &e);
        }
        if self.pending.get(&peer.journal).is_some_and(|q| q.seq <= seq) {
            self.pending.remove(&peer.journal);
        }
        let p = Pending { ctx, seq, head, since: stamp.clock };
        if let Err(e) = self.anchor(B::Gateway, &peer.journal, &p, stamp) {
            return self.tpm_failed("extend", &e);
        }
        // Confirmed by the TPM, not by the tool's exit status.
        match self.tpm.nv_read() {
            Ok(v) if v == self.full => Reply::Sealed,
            Ok(_) => self.tpm_failed("confirm", "index does not hold the sealed head"),
            Err(e) => self.tpm_failed("confirm", &e),
        }
    }

    /// A new gateway epoch (decision 11).
    pub fn new_epoch(&mut self, peer: &Peer) -> Reply {
        if !peer.may_epoch {
            return Reply::Refused(format!("{} may not take an epoch", peer.journal));
        }
        let stamp = match self.tpm.clock() {
            Ok(s) => s,
            Err(e) => return self.tpm_failed("clock", &e),
        };
        if !self.take(EPOCH_I, stamp.clock) {
            return Reply::Refused("no token in the epoch bucket".into());
        }
        let now = match self.tpm.epoch_read() {
            Ok(v) => v,
            Err(e) => return self.tpm_failed("epoch read", &e),
        };
        let want = now + 1;
        let e = Entry::Epoch(Epoch { journal: peer.journal.clone(), value: want, stamp });
        match e.encode().and_then(|l| self.store.append(&l)) {
            Ok(()) => {}
            Err(e) => return Reply::Refused(format!("ledger: {e}")),
        }
        if let Err(e) = self.tpm.epoch_increment() {
            return self.tpm_failed("epoch increment", &e);
        }
        match self.tpm.epoch_read() {
            Ok(v) if v == want => Reply::Epoch(v),
            Ok(v) => {
                self.note("tpm", &format!("epoch read back {v} expected {want}"));
                Reply::Epoch(v)
            }
            Err(e) => self.tpm_failed("epoch read", &e),
        }
    }

    /// Anchor waiting heads while shared tokens last; called on every turn
    /// of the service loop.
    pub fn tick(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let Ok(stamp) = self.tpm.clock() else { return };
        if self.shared.tokens(stamp.clock) == 0 {
            return;
        }
        if self.reconcile().is_err() {
            return;
        }
        let mut names: Vec<(u64, String)> = self.pending.iter().map(|(j, p)| (p.since, j.clone())).collect();
        names.sort();
        for (_, j) in names {
            if !self.take(SHARED_I, stamp.clock) {
                break;
            }
            let p = self.pending.remove(&j).expect("listed");
            if let Err(e) = self.anchor(B::Shared, &j, &p, stamp) {
                self.tpm_failed("extend", &e);
                break;
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn waiting(&self) -> usize {
        self.pending.len()
    }

    /// The value the index must hold, for status output.
    pub fn expected(&self) -> String {
        hex(&self.full)
    }
}
