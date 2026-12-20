//! The service on a fake TPM that computes what a TPM computes, and an
//! in-memory ledger. Numbered as in DDR-008 "To be shown" where they are one
//! of those tests. Every ledger the service writes here is also checked with
//! the open verifier (`attest_anchor::replay`).

use std::cell::{Cell, RefCell};

use attest_anchor::journal::{parse_journal, Journal};
use attest_anchor::ledger::{parse_ledger, Entry, Note, Stamp};
use attest_anchor::replay::{replay, NvMatch};
use attest_anchor::{extend, hex, line_hash, NV_INITIAL};

use crate::core::{inspect, AnchorTpm, LedgerStore, Peer, Reconciled, Reply, Seen, Service};

const MIN: u64 = 60_000;
const DAY: u64 = 24 * 60 * MIN;
const CTX: [u8; 32] = [0xC7; 32];

#[derive(Default)]
struct Fake {
    nv: Cell<[u8; 32]>,
    clock: Cell<u64>,
    reset: Cell<u32>,
    counter: Cell<u64>,
    extends: Cell<u64>,
    fail_extend: Cell<bool>,
    /// Do the extend, then report failure (the tool died after the TPM
    /// acted).
    lie_extend: Cell<bool>,
    /// Report success and change nothing.
    drop_extend: Cell<bool>,
}

impl AnchorTpm for &Fake {
    fn nv_read(&self) -> Result<[u8; 32], String> {
        Ok(self.nv.get())
    }
    fn nv_extend(&self, a: &[u8; 32]) -> Result<(), String> {
        if self.fail_extend.get() {
            return Err("TPM_RC_FAILURE".into());
        }
        if self.drop_extend.get() {
            return Ok(());
        }
        self.nv.set(extend(&self.nv.get(), a));
        self.extends.set(self.extends.get() + 1);
        if self.lie_extend.get() {
            return Err("tool exited 1".into());
        }
        Ok(())
    }
    fn clock(&self) -> Result<Stamp, String> {
        Ok(Stamp { clock: self.clock.get(), reset_count: self.reset.get(), restart_count: 0 })
    }
    fn epoch_read(&self) -> Result<u64, String> {
        Ok(self.counter.get())
    }
    fn epoch_increment(&self) -> Result<(), String> {
        self.counter.set(self.counter.get() + 1);
        Ok(())
    }
}

#[derive(Default)]
struct Mem(RefCell<Vec<u8>>);

impl LedgerStore for &Mem {
    fn load(&mut self) -> Result<Vec<u8>, String> {
        Ok(self.0.borrow().clone())
    }
    fn truncate(&mut self, len: u64) -> Result<(), String> {
        self.0.borrow_mut().truncate(len as usize);
        Ok(())
    }
    fn append(&mut self, line: &str) -> Result<(), String> {
        let mut b = self.0.borrow_mut();
        b.extend_from_slice(line.as_bytes());
        b.push(b'\n');
        Ok(())
    }
}

fn peer(j: &str) -> Peer {
    Peer { journal: j.into(), may_seal: j == "gateway", may_epoch: j == "gateway" }
}

/// A journal of `n` records in the witness's form.
fn journal(n: u64) -> (Vec<u8>, Journal) {
    let mut out = String::new();
    let mut prev = [0u8; 32];
    for seq in 1..=n {
        let l = format!("{{\"seq\":{seq},\"prev\":\"{}\",\"type\":\"x\"}}", hex(&prev));
        prev = line_hash(l.as_bytes());
        out.push_str(&l);
        out.push('\n');
    }
    let b = out.into_bytes();
    let j = parse_journal(&b).unwrap();
    (b, j)
}

fn start<'a>(t: &'a Fake, m: &'a Mem) -> Service<&'a Fake, &'a Mem> {
    Service::start(t, m).unwrap().0
}

fn entries(m: &Mem) -> Vec<Entry> {
    parse_ledger(&m.0.borrow()).unwrap().entries
}

fn notes(m: &Mem, kind: &str) -> usize {
    entries(m).iter().filter(|e| matches!(e, Entry::Note(Note::Said { kind: k, .. }) if k == kind)).count()
}

#[test]
fn head_is_sealed_and_verifies() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    let (_, w) = journal(3);
    assert_eq!(s.head(&peer("witness"), CTX, 3, w.head_at(3).unwrap()), Reply::Sealed);
    let v = replay(&entries(&m), &t.nv.get(), &[("witness", &w)]).unwrap();
    assert_eq!(v.nv_match, NvMatch::Whole);
    assert_eq!(v.journals[0].covered_through, Some(3));
    assert!(v.pass());
}

// DDR-008 test 7: one point flipping every 5 s for a day.
#[test]
fn t7_flapping_day_within_share() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    let (_, w) = journal(17_280);
    for i in 1..=17_280u64 {
        t.clock.set(i * 5_000);
        s.head(&peer("witness"), CTX, i, w.head_at(i).unwrap());
        s.tick();
    }
    // the burst plus a day's share, and not one more
    assert!(t.extends.get() <= 20 + 89, "{} extends", t.extends.get());
    assert!(t.extends.get() >= 89, "{} extends", t.extends.get());
    // the bucket ran empty many times, noted once per time it ran empty,
    // never once per refused head
    assert!(notes(&m, "empty") < 200);
    let v = replay(&entries(&m), &t.nv.get(), &[("witness", &w)]).unwrap();
    assert!(v.pass());
    // what is waiting is the newest head; nothing after the last anchor is
    // claimed as covered
    let f = &v.journals[0];
    assert_eq!(f.after_last_anchor, 17_280 - f.covered_through.unwrap());
}

// DDR-008 test 9: a flapping point drains the shared bucket; the gateway
// still seals.
#[test]
fn t9_gateway_untouched_by_flapping() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    let (_, w) = journal(500);
    for i in 1..=500u64 {
        t.clock.set(i * 1_000);
        s.head(&peer("witness"), CTX, i, w.head_at(i).unwrap());
    }
    assert!(s.waiting() > 0, "the shared bucket must be empty for this test to mean anything");
    let (_, g) = journal(1);
    assert_eq!(s.seal(&peer("gateway"), CTX, 1, g.head_at(1).unwrap()), Reply::Sealed);
    let v = replay(&entries(&m), &t.nv.get(), &[("witness", &w), ("gateway", &g)]).unwrap();
    assert!(v.pass());
}

// DDR-008 test 10: the gateway bucket empty: refused, nothing extended, the
// refusal in the ledger.
#[test]
fn t10_gateway_bucket_empty() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    let (_, g) = journal(30);
    for i in 1..=20u64 {
        assert_eq!(s.seal(&peer("gateway"), CTX, i, g.head_at(i).unwrap()), Reply::Sealed);
    }
    let before = (t.extends.get(), t.nv.get());
    assert!(matches!(s.seal(&peer("gateway"), CTX, 21, g.head_at(21).unwrap()), Reply::Refused(_)));
    assert_eq!((t.extends.get(), t.nv.get()), before);
    assert_eq!(notes(&m, "empty"), 1);
    // a recording journal's head is not refused by the gateway bucket
    let (_, w) = journal(1);
    assert_eq!(s.head(&peer("witness"), CTX, 1, w.head_at(1).unwrap()), Reply::Sealed);
}

// Seal and epoch only for the peer the table allows (DDR-008 test 16, the
// service's half; the socket half is in proto).
#[test]
fn t16_rights_by_peer() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    t.counter.set(40);
    assert!(matches!(s.seal(&peer("witness"), CTX, 1, [1; 32]), Reply::Refused(_)));
    assert!(matches!(s.new_epoch(&peer("witness")), Reply::Refused(_)));
    assert_eq!((t.extends.get(), t.counter.get()), (0, 40));
    assert!(entries(&m).iter().all(|e| !matches!(e, Entry::Anchor(_) | Entry::Epoch(_))));
}

// DDR-008 tests 12 and 17: each start of the gateway gets a new epoch; too
// many too fast are refused and do not touch the counter.
#[test]
fn t12_t17_epochs() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    t.counter.set(40);
    let g = peer("gateway");
    assert_eq!(s.new_epoch(&g), Reply::Epoch(41));
    assert_eq!(s.new_epoch(&g), Reply::Epoch(42));
    assert_eq!(s.new_epoch(&g), Reply::Epoch(43));
    assert!(matches!(s.new_epoch(&g), Reply::Refused(_)));
    assert!(matches!(s.new_epoch(&g), Reply::Refused(_)));
    assert_eq!(t.counter.get(), 43);
    // 6 a day: one more after four hours
    t.clock.set(4 * 60 * MIN + 1);
    assert_eq!(s.new_epoch(&g), Reply::Epoch(44));
}

// DDR-008 test 15: a restart, of the service or of the device, neither
// fills nor empties a bucket.
#[test]
fn t15_restart_keeps_levels() {
    let (t, m) = (Fake::default(), Mem::default());
    let (_, w) = journal(40);
    {
        let mut s = start(&t, &m);
        for i in 1..=20u64 {
            assert_eq!(s.head(&peer("witness"), CTX, i, w.head_at(i).unwrap()), Reply::Sealed);
        }
        assert_eq!(s.head(&peer("witness"), CTX, 21, w.head_at(21).unwrap()), Reply::Queued);
    }
    // the service again
    let mut s = start(&t, &m);
    assert_eq!(s.head(&peer("witness"), CTX, 22, w.head_at(22).unwrap()), Reply::Queued);
    // the device again: resetCount moves, the clock goes on from where it was
    drop(s);
    t.reset.set(t.reset.get() + 1);
    let mut s = start(&t, &m);
    assert_eq!(s.head(&peer("witness"), CTX, 23, w.head_at(23).unwrap()), Reply::Queued);
    // and the epoch bucket the same way
    let g = peer("gateway");
    for _ in 0..3 {
        assert!(matches!(s.new_epoch(&g), Reply::Epoch(_)));
    }
    drop(s);
    let mut s = start(&t, &m);
    assert!(matches!(s.new_epoch(&g), Reply::Refused(_)));
}

// DDR-008 test 18: power cut between ledger and extend. The start finishes
// the extend; the verifier sees the whole ledger.
#[test]
fn t18_untaken_last_entry_is_finished_at_start() {
    let (t, m) = (Fake::default(), Mem::default());
    let (_, w) = journal(5);
    {
        let mut s = start(&t, &m);
        assert_eq!(s.head(&peer("witness"), CTX, 2, w.head_at(2).unwrap()), Reply::Sealed);
        t.fail_extend.set(true); // the ledger line is written, the extend is not
        assert!(matches!(s.head(&peer("witness"), CTX, 5, w.head_at(5).unwrap()), Reply::Refused(_)));
    }
    t.fail_extend.set(false);
    assert_eq!(replay(&entries(&m), &t.nv.get(), &[("witness", &w)]).unwrap().nv_match, NvMatch::AllButLast);
    let (_, st) = Service::start(&t, &m).unwrap();
    assert_eq!(st.reconciled, Reconciled::Completed);
    let v = replay(&entries(&m), &t.nv.get(), &[("witness", &w)]).unwrap();
    assert_eq!(v.nv_match, NvMatch::Whole);
    assert_eq!(v.journals[0].covered_through, Some(5));
    // no break was written for an honest power cut
    assert_eq!(v.breaks, 0);
}

// The tool reports failure after the TPM extended: the next reconcile sees
// the index already in step and writes nothing.
#[test]
fn extend_done_but_reported_failed() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    let (_, w) = journal(3);
    t.lie_extend.set(true);
    assert!(matches!(s.head(&peer("witness"), CTX, 1, w.head_at(1).unwrap()), Reply::Refused(_)));
    t.lie_extend.set(false);
    assert_eq!(s.reconcile().unwrap(), Reconciled::InStep);
    assert_eq!(s.head(&peer("witness"), CTX, 3, w.head_at(3).unwrap()), Reply::Sealed);
    assert!(replay(&entries(&m), &t.nv.get(), &[("witness", &w)]).unwrap().pass());
}

// DDR-008 test 14: an extend made around the service.
#[test]
fn t14_foreign_extend_is_a_break() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    let (_, w) = journal(8);
    assert_eq!(s.head(&peer("witness"), CTX, 3, w.head_at(3).unwrap()), Reply::Sealed);
    t.nv.set(extend(&t.nv.get(), &[0xEE; 32])); // tpm2_nvextend by someone else
    assert_eq!(s.head(&peer("witness"), CTX, 8, w.head_at(8).unwrap()), Reply::Sealed);
    let v = replay(&entries(&m), &t.nv.get(), &[("witness", &w)]).unwrap();
    assert_eq!(v.breaks, 1);
    assert_eq!(v.journals[0].covered_through, Some(8));
    // covered from the break's value, which the verifier cannot tie to the
    // TPM: a finding, never a pass (decision 14)
    assert!(!v.pass());
    // at start too
    t.nv.set(extend(&t.nv.get(), &[0xEF; 32]));
    let (_, st) = Service::start(&t, &m).unwrap();
    assert!(matches!(st.reconciled, Reconciled::Break(_)));
}

// A torn ledger tail is cut at start, and the ledger stays parseable.
#[test]
fn torn_ledger_tail_is_cut() {
    let (t, m) = (Fake::default(), Mem::default());
    let (_, w) = journal(4);
    {
        let mut s = start(&t, &m);
        assert_eq!(s.head(&peer("witness"), CTX, 2, w.head_at(2).unwrap()), Reply::Sealed);
    }
    m.0.borrow_mut().extend_from_slice(b"anchor shared witn");
    let (mut s, st) = Service::start(&t, &m).unwrap();
    assert_eq!(st.torn_tail_cut, 18);
    assert_eq!(s.head(&peer("witness"), CTX, 4, w.head_at(4).unwrap()), Reply::Sealed);
    assert!(replay(&entries(&m), &t.nv.get(), &[("witness", &w)]).unwrap().pass());
}

// seq must rise. The same seq with the same head is a retry and gets the
// answer it got before; the same seq with another head is refused.
#[test]
fn seq_must_rise_retry_is_answered() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    let (_, w) = journal(30);
    assert_eq!(s.head(&peer("witness"), CTX, 3, w.head_at(3).unwrap()), Reply::Sealed);
    let n = t.extends.get();
    assert_eq!(s.head(&peer("witness"), CTX, 3, w.head_at(3).unwrap()), Reply::Sealed);
    assert_eq!(t.extends.get(), n, "a retry spends nothing");
    assert!(matches!(s.head(&peer("witness"), CTX, 3, [9; 32]), Reply::Refused(_)));
    assert!(matches!(s.head(&peer("witness"), CTX, 2, w.head_at(2).unwrap()), Reply::Refused(_)));
    assert!(matches!(s.head(&peer("witness"), CTX, 0, [0; 32]), Reply::Refused(_)));
    // a retry of a waiting head
    for i in 4..=22u64 {
        s.head(&peer("witness"), CTX, i, w.head_at(i).unwrap());
    }
    assert_eq!(s.head(&peer("witness"), CTX, 23, w.head_at(23).unwrap()), Reply::Queued);
    assert_eq!(s.head(&peer("witness"), CTX, 23, w.head_at(23).unwrap()), Reply::Queued);
    assert!(matches!(s.head(&peer("witness"), CTX, 23, [9; 32]), Reply::Refused(_)));
    // a seal retried after its reply was lost
    let (_, g) = journal(2);
    assert_eq!(s.seal(&peer("gateway"), CTX, 2, g.head_at(2).unwrap()), Reply::Sealed);
    let n = t.extends.get();
    assert_eq!(s.seal(&peer("gateway"), CTX, 2, g.head_at(2).unwrap()), Reply::Sealed);
    assert_eq!(t.extends.get(), n);
}

// The journal that has waited longest is served first, whatever its name.
#[test]
fn longest_waiting_first() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    let (_, w) = journal(40);
    let (_, a) = journal(40);
    for i in 1..=20u64 {
        s.head(&peer("witness"), CTX, i, w.head_at(i).unwrap());
    }
    // witness begins waiting first, then "aaa" (a name before it)
    t.clock.set(1);
    assert_eq!(s.head(&peer("witness"), CTX, 21, w.head_at(21).unwrap()), Reply::Queued);
    t.clock.set(2);
    assert_eq!(s.head(&peer("aaa"), CTX, 1, a.head_at(1).unwrap()), Reply::Queued);
    // and keeps writing: its waiting time runs from its first wait
    t.clock.set(3);
    assert_eq!(s.head(&peer("witness"), CTX, 22, w.head_at(22).unwrap()), Reply::Queued);
    // exactly one token later
    t.clock.set(970_788);
    s.tick();
    let v = replay(&entries(&m), &t.nv.get(), &[("witness", &w), ("aaa", &a)]).unwrap();
    let get = |n: &str| v.journals.iter().find(|j| j.name == n).unwrap().covered_through;
    assert_eq!((get("witness"), get("aaa")), (Some(22), None));
}

// An index back at its initial value under a ledger that expects more: the
// service refuses to go on rather than write a break.
#[test]
fn cleared_index_refuses_start() {
    let (t, m) = (Fake::default(), Mem::default());
    let (_, w) = journal(5);
    {
        let mut s = start(&t, &m);
        assert_eq!(s.head(&peer("witness"), CTX, 2, w.head_at(2).unwrap()), Reply::Sealed);
        assert_eq!(s.head(&peer("witness"), CTX, 5, w.head_at(5).unwrap()), Reply::Sealed);
    }
    let before = m.0.borrow().clone();
    t.nv.set(NV_INITIAL); // TPM2_Clear, index defined again
    let e = Service::start(&t, &m).err().expect("must refuse");
    assert!(e.contains("cleared or defined again"), "{e}");
    assert_eq!(*m.0.borrow(), before, "nothing written to the ledger");
    // but a first anchor whose extend was not done is finished, not refused
    let (t2, m2) = (Fake::default(), Mem::default());
    {
        let mut s = start(&t2, &m2);
        t2.fail_extend.set(true);
        assert!(matches!(s.head(&peer("witness"), CTX, 1, w.head_at(1).unwrap()), Reply::Refused(_)));
    }
    t2.fail_extend.set(false);
    assert_eq!(Service::start(&t2, &m2).unwrap().1.reconciled, Reconciled::Completed);
}

// A day later the waiting head is anchored by tick, without a new write.
#[test]
fn waiting_head_is_anchored_later() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    let (_, w) = journal(30);
    for i in 1..=21u64 {
        s.head(&peer("witness"), CTX, i, w.head_at(i).unwrap());
    }
    assert_eq!(s.waiting(), 1);
    t.clock.set(DAY);
    s.tick();
    assert_eq!(s.waiting(), 0);
    let v = replay(&entries(&m), &t.nv.get(), &[("witness", &w)]).unwrap();
    assert_eq!(v.journals[0].covered_through, Some(21));
}

// A seal is confirmed by what the index holds, not by the tool's exit
// status: an extend reported done that did not happen is a refusal.
#[test]
fn seal_confirmed_by_index() {
    let (t, m) = (Fake::default(), Mem::default());
    let mut s = start(&t, &m);
    t.drop_extend.set(true);
    assert!(matches!(s.seal(&peer("gateway"), CTX, 1, [1; 32]), Reply::Refused(_)));
}

// check reports what serve would do and does none of it: an inquiry that
// runs it changes no evidence.
#[test]
fn inspect_changes_nothing() {
    let (t, m) = (Fake::default(), Mem::default());
    let (_, w) = journal(5);
    {
        let mut s = start(&t, &m);
        assert_eq!(s.head(&peer("witness"), CTX, 2, w.head_at(2).unwrap()), Reply::Sealed);
        t.fail_extend.set(true);
        assert!(matches!(s.head(&peer("witness"), CTX, 5, w.head_at(5).unwrap()), Reply::Refused(_)));
        t.fail_extend.set(false);
    }
    m.0.borrow_mut().extend_from_slice(b"anchor sha");
    let (ledger, nv, n) = (m.0.borrow().clone(), t.nv.get(), t.extends.get());
    let i = inspect(&&t, &ledger).unwrap();
    assert!(matches!(i.seen, Seen::Untaken(_)));
    assert_eq!(i.torn_tail, 10);
    assert_eq!((m.0.borrow().clone(), t.nv.get(), t.extends.get()), (ledger.clone(), nv, n));
    // and a foreign extend: reported, no break written
    t.nv.set(extend(&t.nv.get(), &[0xEE; 32]));
    let i = inspect(&&t, &ledger).unwrap();
    assert!(matches!(i.seen, Seen::Foreign(_)));
    assert_eq!(*m.0.borrow(), ledger);
    // and a cleared index
    t.nv.set(NV_INITIAL);
    assert_eq!(inspect(&&t, &ledger).unwrap().seen, Seen::Cleared);
}

#[test]
fn serve_takes_only_a_named_tpm_path_and_no_raw_device() {
    use crate::check_tcti;
    for bad in [None, Some(""), Some("  "), Some("device"), Some("device:"), Some("device:/dev/tpm0"),
                Some("device:/dev/tpmrm"), Some("device:/dev/tpmrm0x"), Some("device:/tmp/tpmrm0")] {
        assert!(check_tcti(bad).is_err(), "{bad:?} accepted");
    }
    for good in ["device:/dev/tpmrm0", "device:/dev/tpmrm1", "swtpm:host=127.0.0.1,port=2321", "tabrmd"] {
        assert!(check_tcti(Some(good)).is_ok(), "{good} refused");
    }
}
