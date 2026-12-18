//! Tests of the replay at the verifier's level, numbered as in DDR-008 "To be
//! shown" where they are one of those tests. The NV value here is computed
//! by `extend`; that `extend` is what a TPM computes is shown on swtpm by the
//! receipt tests, not here.

use crate::journal::{parse_journal, Journal};
use crate::ledger::{parse_ledger, Anchor, Bucket, Entry, Note, Stamp};
use crate::replay::{replay, NvMatch, Parting};
use crate::*;

const S: Stamp = Stamp { clock: 1000, reset_count: 1, restart_count: 0 };
const CTX: [u8; 32] = [0xC7; 32];

/// A journal line the way the witness writes it: seq, prev, then fields.
fn line(seq: u64, prev: &[u8; 32], typ: &str, n: u64) -> String {
    format!("{{\"seq\":{seq},\"prev\":\"{}\",\"boot_id\":\"b-1\",\"type\":\"{typ}\",\"n\":{n}}}", hex(prev))
}

/// A journal of `count` records; record `edit` (if any) gets another field
/// value and the chain is recomputed after it, as a careful forger would.
fn journal_bytes(count: u64, edit: Option<u64>) -> Vec<u8> {
    let mut out = String::new();
    let mut prev = [0u8; 32];
    for seq in 1..=count {
        let n = if Some(seq) == edit { 999 } else { seq };
        let l = line(seq, &prev, "state_change", n);
        prev = line_hash(l.as_bytes());
        out.push_str(&l);
        out.push('\n');
    }
    out.into_bytes()
}

fn parse(b: &[u8]) -> Journal {
    parse_journal(b).unwrap()
}

fn anchor(j: &str, journal: &Journal, seq: u64) -> Entry {
    Entry::Anchor(Anchor::new(Bucket::Shared, j, CTX, seq, journal.head_at(seq).unwrap(), S).unwrap())
}

/// What the TPM holds after extending every anchor in `ledger` (after the
/// last break, from its value).
fn tpm(ledger: &[Entry], skip_last: bool) -> [u8; 32] {
    let mut v = NV_INITIAL;
    let anchors: Vec<&Anchor> = ledger.iter().filter_map(|e| if let Entry::Anchor(a) = e { Some(a) } else { None }).collect();
    let n = if skip_last { anchors.len() - 1 } else { anchors.len() };
    for a in &anchors[..n] {
        v = extend(&v, &a.a);
    }
    v
}

fn ledger_text(entries: &[Entry]) -> Vec<u8> {
    let mut s = String::new();
    for e in entries {
        s.push_str(&e.encode().unwrap());
        s.push('\n');
    }
    s.into_bytes()
}

#[test]
fn index_names_follow_from_definitions() {
    // Same construction as attest-stop's stop_index_name; pinned so a change
    // to the definition is a visible change here.
    assert_eq!(&anchor_index_name()[..2], &[0x00, 0x0B]);
    assert_ne!(anchor_index_name(), gateway_epoch_index_name());
}

#[test]
fn anchor_digest_binds_every_field() {
    let h = [1u8; 32];
    let a = anchor_digest("witness", &CTX, 5, &h).unwrap();
    assert_ne!(a, anchor_digest("gateway", &CTX, 5, &h).unwrap());
    assert_ne!(a, anchor_digest("witness", &[0; 32], 5, &h).unwrap());
    assert_ne!(a, anchor_digest("witness", &CTX, 6, &h).unwrap());
    assert_ne!(a, anchor_digest("witness", &CTX, 5, &[2; 32]).unwrap());
    assert!(anchor_digest("Witness", &CTX, 5, &h).is_err());
    assert!(anchor_digest("", &CTX, 5, &h).is_err());
}

// DDR-008 test 1, at this level: two journals anchored through the ledger.
#[test]
fn t1_two_journals_verify() {
    let w = parse(&journal_bytes(5, None));
    let g = parse(&journal_bytes(3, None));
    let l = vec![anchor("witness", &w, 2), anchor("gateway", &g, 1), anchor("witness", &w, 5), anchor("gateway", &g, 3)];
    let v = replay(&l, &tpm(&l, false), &[("witness", &w), ("gateway", &g)]).unwrap();
    assert_eq!(v.nv_match, NvMatch::Whole);
    assert!(v.pass());
    let wf = v.journals.iter().find(|j| j.name == "witness").unwrap();
    assert_eq!((wf.covered_through, wf.after_last_anchor), (Some(5), 0));
}

// DDR-008 test 2: one covered record edited, chain recomputed.
#[test]
fn t2_edited_covered_record() {
    let w = parse(&journal_bytes(6, None));
    let l = vec![anchor("witness", &w, 2), anchor("witness", &w, 4), anchor("witness", &w, 6)];
    let nv = tpm(&l, false);
    let forged = parse(&journal_bytes(6, Some(3)));
    let v = replay(&l, &nv, &[("witness", &forged)]).unwrap();
    assert!(!v.pass());
    assert_eq!(v.journals[0].parting, Some(Parting::Differs { seq: 4, last_good: Some(2) }));
}

// DDR-008 test 3: the journal cut after its last anchor but one.
#[test]
fn t3_cut_journal() {
    let w = parse(&journal_bytes(6, None));
    let l = vec![anchor("witness", &w, 2), anchor("witness", &w, 4), anchor("witness", &w, 6)];
    let nv = tpm(&l, false);
    let cut = parse(&journal_bytes(4, None));
    let v = replay(&l, &nv, &[("witness", &cut)]).unwrap();
    assert_eq!(v.journals[0].parting, Some(Parting::Missing { seq: 6, journal_last: 4 }));
}

// DDR-008 test 4: the journal replaced by an older copy of itself.
#[test]
fn t4_older_copy() {
    let w = parse(&journal_bytes(9, None));
    let l = vec![anchor("witness", &w, 3), anchor("witness", &w, 9)];
    let nv = tpm(&l, false);
    let older = parse(&journal_bytes(5, None));
    let v = replay(&l, &nv, &[("witness", &older)]).unwrap();
    assert_eq!(v.journals[0].parting, Some(Parting::Missing { seq: 9, journal_last: 5 }));
}

// DDR-008 test 5: a ledger entry written, the extend not done.
#[test]
fn t5_untaken_last_entry() {
    let w = parse(&journal_bytes(5, None));
    let l = vec![anchor("witness", &w, 2), anchor("witness", &w, 5)];
    let v = replay(&l, &tpm(&l, true), &[("witness", &w)]).unwrap();
    assert_eq!(v.nv_match, NvMatch::AllButLast);
    assert_eq!(v.untaken, Some(("witness".to_string(), 5)));
    let f = &v.journals[0];
    assert_eq!((f.covered_through, f.after_last_anchor), (Some(2), 3));
    assert!(v.pass());
}

// Any other value is a mismatch, and nothing is covered.
#[test]
fn other_value_is_mismatch() {
    let w = parse(&journal_bytes(5, None));
    let l = vec![anchor("witness", &w, 2), anchor("witness", &w, 5)];
    assert!(replay(&l, &NV_INITIAL, &[("witness", &w)]).is_err());
    assert!(replay(&l, &[9u8; 32], &[("witness", &w)]).is_err());
}

// DDR-008 test 11: a gateway call_started sealed, the journal cut before it.
#[test]
fn t11_sealed_action_missing() {
    let g = parse(&journal_bytes(4, None));
    let l = vec![anchor("gateway", &g, 4)];
    let nv = tpm(&l, false);
    let cut = parse(&journal_bytes(3, None));
    let v = replay(&l, &nv, &[("gateway", &cut)]).unwrap();
    assert_eq!(v.journals[0].parting, Some(Parting::Missing { seq: 4, journal_last: 3 }));
    // and a journal not given at all, where the TPM holds an anchor for it
    let v = replay(&l, &nv, &[]).unwrap();
    assert_eq!(v.journals[0].parting, Some(Parting::NoJournal { sealed_seq: 4 }));
}

// DDR-008 test 13: a ledger entry appended by hand after the last anchor,
// naming the head of an edited journal.
#[test]
fn t13_hand_appended_entry_covers_nothing() {
    let w = parse(&journal_bytes(7, None));
    let mut l = vec![anchor("witness", &w, 2), anchor("witness", &w, 5)];
    let nv = tpm(&l, false);
    let forged = parse(&journal_bytes(7, Some(7)));
    l.push(anchor("witness", &forged, 7));
    let v = replay(&l, &nv, &[("witness", &forged)]).unwrap();
    assert_eq!(v.nv_match, NvMatch::AllButLast);
    let f = &v.journals[0];
    assert_eq!((f.covered_through, f.after_last_anchor), (Some(5), 2));
    // The same, editing a covered record: the forger's entry does not help.
    let forged = parse(&journal_bytes(7, Some(4)));
    let mut l2 = l[..2].to_vec();
    l2.push(anchor("witness", &forged, 7));
    let v = replay(&l2, &nv, &[("witness", &forged)]).unwrap();
    assert_eq!(v.journals[0].parting, Some(Parting::Differs { seq: 5, last_good: Some(2) }));
}

// DDR-008 test 14, verifier side: an extend made around the service.
#[test]
fn t14_break() {
    let w = parse(&journal_bytes(8, None));
    let a1 = anchor("witness", &w, 3);
    let a2 = anchor("witness", &w, 5);
    let a3 = anchor("witness", &w, 8);
    let mut v = NV_INITIAL;
    for a in [&a1, &a2] {
        if let Entry::Anchor(x) = a {
            v = extend(&v, &x.a);
        }
    }
    let foreign = extend(&v, &[0xEE; 32]); // tpm2_nvextend by someone else
    let after = if let Entry::Anchor(x) = &a3 { extend(&foreign, &x.a) } else { unreachable!() };

    // Without the break the ledger cannot match: a mismatch, as before
    // decision 14.
    let plain = vec![a1.clone(), a2.clone(), a3.clone()];
    assert!(replay(&plain, &after, &[("witness", &w)]).is_err());

    // With it, the anchor after the break is reported as covering, from the
    // break's value; the ones before it are no longer covered by anything.
    // The verdict is not a pass: the break's value is tied to nothing the
    // verifier holds (decision 14).
    let l = vec![a1, a2, Entry::Note(Note::Break { observed: foreign }), a3];
    let r = replay(&l, &after, &[("witness", &w)]).unwrap();
    assert_eq!(r.breaks, 1);
    let f = &r.journals[0];
    assert_eq!((f.covered_through, f.lost_to_break), (Some(8), None));
    assert!(!r.pass());

    // Break before the last anchor of the journal was taken: records 1..5
    // were anchored only before the break.
    let w2 = parse(&journal_bytes(8, None));
    let l = vec![anchor("witness", &w2, 5), Entry::Note(Note::Break { observed: foreign })];
    let r = replay(&l, &foreign, &[("witness", &w2)]).unwrap();
    let f = &r.journals[0];
    assert_eq!((f.covered_through, f.lost_to_break, f.after_last_anchor), (None, Some(5), 8));

    // A break written by whoever holds the storage, at the end, to explain
    // away an edit: the edited records are not covered; it takes proof away.
    let forged = parse(&journal_bytes(8, Some(2)));
    let l = vec![anchor("witness", &w2, 5), Entry::Note(Note::Break { observed: foreign })];
    let r = replay(&l, &foreign, &[("witness", &forged)]).unwrap();
    assert_eq!(r.journals[0].covered_through, None);
}

#[test]
fn ledger_round_trip_and_refusals() {
    let w = parse(&journal_bytes(3, None));
    let l = vec![
        anchor("witness", &w, 3),
        Entry::Epoch(crate::ledger::Epoch { journal: "gateway".into(), value: 8040, stamp: S }),
        Entry::Note(Note::Said { kind: "empty".into(), words: "shared".into() }),
        Entry::Note(Note::Break { observed: [7; 32] }),
    ];
    let text = ledger_text(&l);
    let p = parse_ledger(&text).unwrap();
    assert_eq!((p.entries, p.torn_tail), (l.clone(), 0));

    // torn tail: bytes after the last newline are no entry
    let mut t = text.clone();
    t.extend_from_slice(b"anchor witn");
    assert_eq!(parse_ledger(&t).unwrap().torn_tail, 11);

    // A that does not follow from the fields
    let s = String::from_utf8(ledger_text(&l[..1])).unwrap();
    let a_hex = if let Entry::Anchor(a) = &l[0] { hex(&a.a) } else { unreachable!() };
    let bad = s.replace(&a_hex, &hex(&[0u8; 32]));
    assert!(parse_ledger(bad.as_bytes()).unwrap_err().contains("A does not follow"));

    // empty line, uppercase hex, leading zero, unknown entry
    assert!(parse_ledger(b"\n").is_err());
    assert!(parse_ledger(s.to_uppercase().replace("ANCHOR WITNESS", "anchor witness").as_bytes()).is_err());
    assert!(parse_ledger(b"epoch gateway 08040 1 1 0\n").is_err());
    assert!(parse_ledger(b"stamp witness\n").is_err());
    assert!(parse_ledger(b"note other words\n").is_err());

    // the bucket is read back, and an unknown one refused
    let g = Entry::Anchor(Anchor::new(Bucket::Gateway, "gateway", CTX, 3, w.head_at(3).unwrap(), S).unwrap());
    let gl = ledger_text(std::slice::from_ref(&g));
    assert_eq!(parse_ledger(&gl).unwrap().entries, vec![g]);
    let bad = String::from_utf8(gl).unwrap().replacen("anchor gateway", "anchor nowhere", 1);
    assert!(parse_ledger(bad.as_bytes()).unwrap_err().contains("unknown bucket"));

    // seq going back is refused by the replay
    let l = vec![anchor("witness", &w, 3), anchor("witness", &w, 2)];
    assert!(replay(&l, &tpm(&l, false), &[("witness", &w)]).is_err());
}

#[test]
fn journal_rule() {
    let ok = journal_bytes(3, None);
    assert_eq!(parse(&ok).last_seq(), 3);

    // empty line
    let mut b = ok.clone();
    b.push(b'\n');
    assert!(parse_journal(&b).unwrap_err().contains("empty line"));

    // first prev not zero
    let l = line(1, &[1; 32], "x", 1);
    assert!(parse_journal(format!("{l}\n").as_bytes()).unwrap_err().contains("chain broken"));

    // seq gap
    let l1 = line(1, &[0; 32], "x", 1);
    let l3 = line(3, &line_hash(l1.as_bytes()), "x", 3);
    assert!(parse_journal(format!("{l1}\n{l3}\n").as_bytes()).unwrap_err().contains("seq 3, want 2"));

    // torn tail after the last newline: reported, not a record
    let mut b = ok.clone();
    b.extend_from_slice(b"{\"seq\":4,\"pr");
    let j = parse(&b);
    assert_eq!((j.last_seq(), j.torn_tail), (3, 12));

    // torn line followed by journal_tail_incomplete, as the witness writes it
    let torn = "{\"seq\":4,\"prev\":\"ab";
    let mut s = String::from_utf8(ok.clone()).unwrap();
    s.push_str(torn);
    s.push('\n');
    let tail = format!(
        "{{\"seq\":4,\"prev\":\"{}\",\"boot_id\":\"b-2\",\"type\":\"journal_tail_incomplete\",\"torn_bytes\":{}}}",
        hex(&line_hash(torn.as_bytes())),
        torn.len()
    );
    let good = format!("{s}{tail}\n");
    let j = parse(good.as_bytes());
    assert_eq!((j.last_seq(), j.torn_lines), (4, 1));

    // torn line followed by an ordinary record: refused
    let other = tail.replace("journal_tail_incomplete", "state_change");
    assert!(parse_journal(format!("{s}{other}\n").as_bytes()).is_err());

    // torn line as the last line: refused
    assert!(parse_journal(s.as_bytes()).is_err());
}

// Whoever holds the storage writes the break. Records 1..6 were honestly
// anchored. The holder edits record 3, recomputes the chain, extends the
// index with anchors for the forged heads and writes a ledger that starts
// with a break naming the value before those extends (the real one). The
// edited records must not come back as a pass (DDR-008 decision 14: a break
// is a finding, never a pass).
#[test]
fn a_break_written_by_the_holder_does_not_pass_edited_records() {
    let w = parse(&journal_bytes(6, None));
    let honest = vec![anchor("witness", &w, 2), anchor("witness", &w, 4), anchor("witness", &w, 6)];
    let real = tpm(&honest, false);
    let forged = parse(&journal_bytes(6, Some(3)));
    let (a4, a6) = (anchor("witness", &forged, 4), anchor("witness", &forged, 6));
    let mut nv = real;
    for e in [&a4, &a6] {
        if let Entry::Anchor(a) = e {
            nv = extend(&nv, &a.a);
        }
    }
    let l = vec![Entry::Note(Note::Break { observed: real }), a4, a6];
    let v = replay(&l, &nv, &[("witness", &forged)]).unwrap();
    assert_eq!(v.breaks, 1);
    assert!(!v.pass(), "edited records passed after a holder-written break: {:?}", v.journals[0]);
}

// Audit, low: `head_at` took `(seq - 1) as usize`, which on a 32-bit target
// (wasm32, where the verifier runs in a browser) drops the high bits. An
// anchor at seq 2^32 + 1 then read the head of record 1, and a journal cut
// to its first record looked covered.
#[test]
fn a_seq_past_usize_is_missing_not_record_one() {
    let w = parse(&journal_bytes(3, None));
    let big = (1u64 << 32) + 1;
    let h = w.head_at(1).unwrap();
    assert_eq!(w.head_at(big), None);
    let l = vec![Entry::Anchor(Anchor::new(Bucket::Shared, "witness", CTX, big, h, S).unwrap())];
    let v = replay(&l, &tpm(&l, false), &[("witness", &w)]).unwrap();
    assert!(!v.pass());
    assert_eq!(v.journals[0].parting, Some(Parting::Missing { seq: big, journal_last: 3 }));
}
