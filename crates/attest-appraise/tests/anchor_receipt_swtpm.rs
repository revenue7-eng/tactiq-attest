//! Anchor receipts (`verify_anchor_receipt`, DDR-008 decision 8) against
//! bytes from a real TPM.
//!
//! Everything in `fixtures/anchor/` is made by `fixtures/anchor/make.sh`:
//! `tactiq-anchor` of this tree on swtpm 0.7.3 with tpm2-tools 5.6, an AK
//! made by `tpm2_createak` at 0x81010100, device id `TACTIQ-SWTPM-01`,
//! PCRs 0, 1 and 8 at their reset value. The witness wrote six records and
//! had the service anchor through record 5; the gateway sealed its
//! `call_started` records 1 and 3 through the service's socket.
//!
//! * `good`: receipt for nonce N1, the ledger as the service wrote it;
//! * `untaken`: the same with one more anchor line (witness 6) whose extend
//!   was never done, as after a power cut between ledger and extend; N2;
//! * `forge-*`: assembled by `fixtures/anchor/forge.py` as a process that can
//!   use the AK: genuine TPM signatures, put together wrongly; for N3.
//!   `forge-control` is assembled the same way honestly and must pass, so
//!   each refusal of the others is the check's, not the script's.
//!
//! DDR-008 "To be shown" tests 1 and 8 are here on real bytes; 2, 3 and 11
//! again, with the TPM's value instead of a computed one.

use attest_anchor::journal::{parse_journal, Journal};
use attest_anchor::replay::{NvMatch, Parting};
use attest_appraise::{verify_anchor_receipt, AkKey, AnchorTrust};
use attest_envelope::DEVICE_ID_LEN;
use sha2::{Digest, Sha256};

const N1: [u8; 32] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11,
    0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const N2: [u8; 16] = [0xa5; 16];
const N3: [u8; 24] = [0x5a; 24];

const GOOD: &[u8] = include_bytes!("fixtures/anchor/good.tqar");
const GOOD_LEDGER: &[u8] = include_bytes!("fixtures/anchor/good.tqar.ledger");
const UNTAKEN: &[u8] = include_bytes!("fixtures/anchor/untaken.tqar");
const UNTAKEN_LEDGER: &[u8] = include_bytes!("fixtures/anchor/untaken.tqar.ledger");
const FORGE_LEDGER: &[u8] = include_bytes!("fixtures/anchor/forge.ledger");
const WITNESS: &[u8] = include_bytes!("fixtures/anchor/witness.jsonl");
const GATEWAY: &[u8] = include_bytes!("fixtures/anchor/gateway.jsonl");

fn ak() -> AkKey {
    AkKey::from_tpm2b_public(include_bytes!("fixtures/anchor/ak.pub")).unwrap()
}

fn trust<'a>(ak: &'a AkKey, nonce: &'a [u8]) -> AnchorTrust<'a> {
    let mut id = [0u8; DEVICE_ID_LEN];
    id[..15].copy_from_slice(b"TACTIQ-SWTPM-01");
    AnchorTrust {
        ak,
        device_id: id,
        pcr_selection: attest_envelope::encode_pcr_selection(0x000B, [0x03, 0x01, 0x00]),
        pcr_composite: Sha256::digest([0u8; 96]).into(),
        nonce,
    }
}

fn j(b: &[u8]) -> Journal {
    parse_journal(b).unwrap()
}

/// The witness journal with one record's content changed and the chain
/// recomputed after it, as a careful forger with the storage would.
fn edited_witness(seq: usize) -> Vec<u8> {
    let text = String::from_utf8(WITNESS.to_vec()).unwrap();
    let mut prev = "0".repeat(64);
    let mut out = String::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let body = line.split_once(",\"boot_id\"").unwrap().1;
        let body = if n == seq { body.replace("\"n\":", "\"n\":9") } else { body.to_string() };
        let l = format!("{{\"seq\":{n},\"prev\":\"{prev}\",\"boot_id\"{body}");
        prev = attest_anchor::hex(&attest_anchor::line_hash(l.as_bytes()));
        out.push_str(&l);
        out.push('\n');
    }
    out.into_bytes()
}

fn refused(receipt: &[u8], ledger: &[u8], nonce: &[u8]) -> String {
    let k = ak();
    let (w, g) = (j(WITNESS), j(GATEWAY));
    verify_anchor_receipt(receipt, ledger, &[("witness", &w), ("gateway", &g)], &trust(&k, nonce)).unwrap_err()
}

// DDR-008 test 1: two journals anchored through the ledger verify against a
// fresh receipt.
#[test]
fn t1_two_journals_verify_against_a_fresh_receipt() {
    let k = ak();
    let (w, g) = (j(WITNESS), j(GATEWAY));
    let f = verify_anchor_receipt(GOOD, GOOD_LEDGER, &[("witness", &w), ("gateway", &g)], &trust(&k, &N1)).unwrap();
    assert_eq!(f.verdict.nv_match, NvMatch::Whole);
    assert!(f.verdict.pass());
    assert_eq!(f.anchors, 4);
    let by = |n: &str| f.verdict.journals.iter().find(|x| x.name == n).unwrap().clone();
    let (fw, fg) = (by("witness"), by("gateway"));
    assert_eq!((fw.records, fw.covered_through, fw.after_last_anchor), (6, Some(5), 1));
    assert_eq!((fg.records, fg.covered_through, fg.after_last_anchor), (3, Some(3), 0));
}

// DDR-008 test 2 on the TPM's value: a covered record edited, chain
// recomputed.
#[test]
fn t2_edited_record_parts_from_the_tpm() {
    let k = ak();
    let (w, g) = (j(&edited_witness(3)), j(GATEWAY));
    let f = verify_anchor_receipt(GOOD, GOOD_LEDGER, &[("witness", &w), ("gateway", &g)], &trust(&k, &N1)).unwrap();
    assert!(!f.verdict.pass());
    let fw = f.verdict.journals.iter().find(|x| x.name == "witness").unwrap();
    assert_eq!(fw.parting, Some(Parting::Differs { seq: 5, last_good: Some(2) }));
    // and an edit after the last anchor is not covered, so not a parting
    let w = j(&edited_witness(6));
    let f = verify_anchor_receipt(GOOD, GOOD_LEDGER, &[("witness", &w), ("gateway", &g)], &trust(&k, &N1)).unwrap();
    assert!(f.verdict.pass());
}

// DDR-008 tests 3 and 11 on the TPM's value: a journal cut before a sealed
// record.
#[test]
fn t3_t11_cut_journals() {
    let k = ak();
    let w = j(WITNESS);
    let cut_g: Vec<u8> = GATEWAY.split_inclusive(|&b| b == b'\n').take(2).flatten().copied().collect();
    let g = j(&cut_g);
    let f = verify_anchor_receipt(GOOD, GOOD_LEDGER, &[("witness", &w), ("gateway", &g)], &trust(&k, &N1)).unwrap();
    let fg = f.verdict.journals.iter().find(|x| x.name == "gateway").unwrap();
    assert_eq!(fg.parting, Some(Parting::Missing { seq: 3, journal_last: 2 }));
    // a journal not handed over at all, where the TPM holds anchors for it:
    // the replay parts at the first sealed record it cannot find
    let f = verify_anchor_receipt(GOOD, GOOD_LEDGER, &[("witness", &w)], &trust(&k, &N1)).unwrap();
    let fg = f.verdict.journals.iter().find(|x| x.name == "gateway").unwrap();
    assert_eq!(fg.parting, Some(Parting::NoJournal { sealed_seq: 1 }));
    assert!(!f.verdict.pass());
}

// DDR-008 test 5 on the TPM's value: a ledger entry whose extend was not
// done is accepted and named; the record it names is not covered.
#[test]
fn t5_untaken_last_entry_on_a_real_receipt() {
    let k = ak();
    let (w, g) = (j(WITNESS), j(GATEWAY));
    let f = verify_anchor_receipt(UNTAKEN, UNTAKEN_LEDGER, &[("witness", &w), ("gateway", &g)], &trust(&k, &N2))
        .unwrap();
    assert_eq!(f.verdict.nv_match, NvMatch::AllButLast);
    assert_eq!(f.verdict.untaken, Some(("witness".to_string(), 6)));
    let fw = f.verdict.journals.iter().find(|x| x.name == "witness").unwrap();
    assert_eq!((fw.covered_through, fw.after_last_anchor), (Some(5), 1));
    assert_eq!(f.certified, verify_anchor_receipt(GOOD, GOOD_LEDGER, &[], &trust(&k, &N1)).unwrap().certified);
}

// DDR-008 test 8: certify and quote from different TPM boots.
#[test]
fn t8_two_boots_are_refused() {
    let e = refused(include_bytes!("fixtures/anchor/forge-boots.tqar"), FORGE_LEDGER, &N3);
    assert!(e.contains("one TPM boot"), "{e}");
}

#[test]
fn the_forger_can_assemble_an_honest_one() {
    let k = ak();
    let (w, g) = (j(WITNESS), j(GATEWAY));
    let control = include_bytes!("fixtures/anchor/forge-control.tqar");
    let f = verify_anchor_receipt(control, FORGE_LEDGER, &[("witness", &w), ("gateway", &g)], &trust(&k, &N3)).unwrap();
    assert!(f.verdict.pass());
    // without the journals the TPM holds anchors for, a receipt confirms
    // nothing about them: no journal is a parting, not a pass
    let f = verify_anchor_receipt(control, FORGE_LEDGER, &[], &trust(&k, &N3)).unwrap();
    assert!(!f.verdict.pass());
}

#[test]
fn forgeries_are_refused_for_their_own_reason() {
    for (name, bytes, why) in [
        ("key", &include_bytes!("fixtures/anchor/forge-key.tqar")[..], "nv certify: signature does not verify"),
        ("index", &include_bytes!("fixtures/anchor/forge-index.tqar")[..], "another NV index"),
        ("domain", &include_bytes!("fixtures/anchor/forge-domain.tqar")[..], "not bound to this receipt's message"),
        ("counter", &include_bytes!("fixtures/anchor/forge-counter.tqar")[..], "the message counter says 99"),
        ("stale", &include_bytes!("fixtures/anchor/forge-stale.tqar")[..], "bound to another ledger or nonce"),
    ] {
        let e = refused(bytes, FORGE_LEDGER, &N3);
        assert!(e.contains(why), "{name}: {e}");
    }
}

#[test]
fn a_receipt_answers_its_own_challenge_only() {
    assert!(refused(GOOD, GOOD_LEDGER, &N2).contains("another challenge"));
}

#[test]
fn the_ledger_must_be_the_one_named() {
    // the untaken ledger is the good one plus a line: not the one good names
    assert!(refused(GOOD, UNTAKEN_LEDGER, &N1).contains("ledger:"));
    let mut short = GOOD_LEDGER.to_vec();
    short.pop();
    assert!(refused(GOOD, &short, &N1).contains("ledger:"));
    // a line that changes neither the count of anchors nor the replay: only
    // the ledger's hash in the signed state catches it
    let mut noted = GOOD_LEDGER.to_vec();
    noted.extend_from_slice(b"note tpm added afterwards\n");
    let e = refused(GOOD, &noted, &N1);
    assert!(e.contains("bytes the receipt names"), "{e}");
}

#[test]
fn another_ak_is_refused() {
    let other = AkKey::from_tpm2b_public(include_bytes!("fixtures/anchor/other-ak.pub")).unwrap();
    let e = verify_anchor_receipt(GOOD, GOOD_LEDGER, &[], &trust(&other, &N1)).unwrap_err();
    assert!(e.contains("quote: signature does not verify"), "{e}");
}

#[test]
fn an_anchor_receipt_is_not_a_stop_receipt() {
    assert!(attest_stop::Receipt::parse(GOOD).is_err());
}

#[test]
fn a_bundle_swapped_under_the_message_is_refused() {
    // The good receipt with its nonce section replaced, nothing re-signed.
    use attest_anchor::receipt::{Receipt, RECEIPT_MAGIC};
    use attest_envelope::{build_bundle, parse_bundle, TAG_VERIFIER_NONCE};
    let mut r = Receipt::parse_as(RECEIPT_MAGIC, GOOD).unwrap();
    let secs = parse_bundle(&r.bundle).unwrap();
    let parts: Vec<(u16, &[u8])> =
        secs.iter().map(|s| (s.tag, if s.tag == TAG_VERIFIER_NONCE { &N2[..] } else { s.body })).collect();
    r.bundle = build_bundle(&parts).unwrap();
    let e = refused(&r.encode_as(RECEIPT_MAGIC).unwrap(), GOOD_LEDGER, &N2);
    assert!(e.contains("does not hash to the signed evidence_hash"), "{e}");
}

#[test]
fn another_build_or_another_device_is_refused() {
    let k = ak();
    let mut t = trust(&k, &N1);
    t.pcr_composite = [7; 32];
    let e = verify_anchor_receipt(GOOD, GOOD_LEDGER, &[], &t).unwrap_err();
    assert!(e.contains("not the reference build"), "{e}");
    let mut t = trust(&k, &N1);
    t.device_id[0] = b'X';
    let e = verify_anchor_receipt(GOOD, GOOD_LEDGER, &[], &t).unwrap_err();
    assert!(e.contains("receipt is from device"), "{e}");
}
