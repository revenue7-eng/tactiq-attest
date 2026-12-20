# DDR-008: Append-only journals anchored in a TPM extend index

Status: accepted, partly implemented. The anchor service, the verifier and
the receipt are in this repository (#45 to #48, #50, #53, #55, #59) and
`tests/anchor-tpm/run.sh` holds on swtpm in CI and on a second machine. The
writers (witness, gateway), the packaging in the OS image, the SELinux
assertion and the bench board are not done yet; see Shown so far. New
record; does not change DDR-004 to DDR-007. Amends nothing; it sets a budget
that later NV users must fit into.

## Context

Several components of TactiQ Edge and Box keep append-only journals whose
worth is that they were not changed after the fact:

- the physical-state witness (`events.jsonl`, evidence crops named by hash);
- the agent gateway: decisions, operator approvals and edits, refusals; its
  status of a decision is appended, never overwritten;
- the agent's memory: typed records signed by the operator, numbered.

Each keeps a hash chain (`prev` = SHA-256 of the previous line). A chain is
tamper evidence, not a seal: whoever can write the journal can recompute it
end to end, cut the tail, or put back an older copy, and it verifies. The
party the seal must hold against includes whoever has the storage in hand
after an incident: the device off, the eMMC written elsewhere, the device
booted again into the measured build.

Facts relied on, read on the bench board (Rock 5A, Infineon SLB9670) on
2026-12-09: `ownerAuthSet: 1`, `lockoutAuthSet: 1`, `endorsementAuthSet: 0`
(owner and lockout closed on 2026-11-26, secrets off the device; tactiq-os
`measurements/tpm-owner-closed-dev-20261126.md`); `phEnable: 0` (platform
hierarchy disabled after boot, so `TPM2_Clear` needs the lockout secret).

The witness's event rate is not bounded by the witness: an event is written
once `confirm_frames` voting frames in a row agree. With the demonstration
cartridge (`process_fps` 2, `confirm_frames` 10) one point that flips between
two classes yields 720 events an hour. DDR-006 holds 500 000 NV write cycles
for this TPM, from a vendor forum answer, not the datasheet. NV already has
two writers here: the epoch counter (DDR-006, one write per agent start) and
the stop counter (trip and recover). Reads, quotes and `NV_Certify` do not
write NV; the agent's 30 s quote cycle costs nothing against it.

The gateway adds two needs of its own. An operator approval, once used, must
not be usable again, across a restart or a restored disk. And a write the
gateway makes to a process (a setpoint into a PLC) must not be erasable from
the record afterwards: the worst case for an agent acting on a plant is an
action that happened and left no trace.

## Decisions

1. **One extend index holds the head of every anchored journal.** An NV
   index of type extend (`TPM_NT_EXTEND`, SHA-256), at `0x0150001A`, with
   `authwrite`, `authread` and `no_da`, an empty index authorization, not
   `orderly`.
   The owner defines it at provisioning while the owner secret is present;
   only the owner secret can undefine it. No edit of the storage, no root
   process and no reboot resets its value.

   `no_da`, because the authorization is empty and there is nothing to
   guess. Without it a use of the index followed by a power cut counts as a
   failed try, and a TPM in dictionary-attack lockout refuses the extend.

   The first version of this record put the index at `0x01500018`. That
   handle belongs to the rollback floor of the tactiq-os bootloader, defined
   under the platform hierarchy: with the floor in place the anchor index
   could not be defined, and with the anchor index defined first the
   bootloader would refuse to boot. No device had the anchor index. Handles
   in use:

   | NV index | what | defined by |
   |---|---|---|
   | `0x01500016` | the agent's epoch counter (DDR-006) | owner |
   | `0x01500017` | the stop counter | owner |
   | `0x01500018` | the rollback floor | the bootloader, platform |
   | `0x01500019` | the gateway's epoch counter (decision 11) | owner |
   | `0x0150001A` | the anchor index | owner |

2. **What is extended.** For journal `J` (a short ASCII name: `witness`,
   `gateway`, `memory`), up to record `seq` whose line hashes to `head`, in
   the context `ctx` the journal binds to (32 bytes: for the witness, the
   cartridge manifest SHA-256; zeros where there is none):
   `A = SHA-256("tactiq-journal-anchor/1" || len(J) || J || ctx || seq_be64 || head)`.
   The TPM computes `NV = SHA-256(NV || A)`.

   `J` is 1 to 32 bytes of `a-z`, `0-9`, `_` and `-`, and `len(J)` is one
   byte. `head` is the SHA-256 of the line of record `seq`, its bytes without
   the newline. Before its first extend the index reads as 32 zero bytes.
   The rule every anchored journal's lines follow (record prefix
   `{"seq":<n>,"prev":"<64 hex>"`, `seq` from 1 with no gap, `prev` of the
   first record 64 zeros, a torn line accepted only before a
   `journal_tail_incomplete` record) is written in `attest-anchor`
   (`journal.rs`), taken from the witness, which writes exactly that. It is
   stricter than the witness's own chain check, and it is the one a
   verifier applies. The rest of a line is the writer's.

3. **The anchor service keeps a ledger and writes it before the TPM.** For
   every anchor it appends `{J, ctx, seq, head, A}` to its own append-only
   ledger, then extends. The journals carry no line written by the service;
   the witness's only changes are to hand its head to the service after a
   write and to record `anchor_failed` (decision 7).
   A power cut between ledger and extend leaves one ledger entry the TPM has
   not taken: the verifier accepts the NV value equal to the replay of the
   whole ledger, or of all but its last `anchor` entry, and says which. Any
   other value is a mismatch. The service, at its start and before every
   TPM write, finishes such an entry: the ledger line is durable, so the
   intent is recorded, and the extend is done then. Without that, the next
   extend would build on the value without it, ledger and index would part
   for good, and every honest power cut would become a break (decision 14).
   For the gateway this seals a `call_started` whose bus write was never
   made; at its next start the gateway reports it as outcome unknown, the
   rule already written for it.

   The ledger holds three kinds of entry: `anchor`, which is extended;
   `epoch`, a grant of a gateway epoch (decision 11), which increments the
   counter and is not extended; and `note` (bucket empty, head refused, TPM
   failure, break of decision 14), which touches no NV. Replay takes
   `anchor` entries only. A `note` is the service's word, not evidence, and
   covers nothing.

4. **NV writes have one budget, shared by every writer, and each writer
   enforces its own share.** The TPM does not report how often an index was
   written, so the budget is a table, not a meter: device life `L` years,
   endurance `E` cycles, and a share per writer, each enforced in code by the
   writer that owns it. First table, for `E` = 500 000 (unconfirmed, see
   Context) and `L` = 10:

   | Writer | Share | Per day | Enforced by | When used up |
   |---|---|---|---|---|
   | attestation agent epoch (DDR-006) | 5 % | 6 | one write per agent start | a restart loop is a failed unit |
   | stop counter | 5 % | 6 | trip and recover only | not reachable in normal use |
   | gateway epoch (decision 11) | 5 % | 6 | this service, epoch bucket (burst 3) | the gateway does not start; a restart loop is a failed unit |
   | gateway anchors, before a bus write (decision 12) | 20 % | 27 | this service, gateway bucket | the bus write is refused |
   | anchors of the other journals | 65 % | 89 | this service, shared bucket | batched; the window grows; writing goes on |

   The shares are an estimate, not a measurement: no site with an agent
   writing to a process exists yet. They change by amendment once one does.

   A new NV writer is added by amending this table, not by taking from it
   silently.

5. **Anchors are spent from two token buckets in the service.** The gateway
   has a bucket of its own (refill at its share, 27 a day at the first
   table); the witness and the other journals share the second (89 a day),
   each with a burst of 20. Without the split, one flapping witness point
   would drain the tokens and the gateway would refuse control actions
   because a light flickered. In the shared bucket, while tokens remain every
   write a journal reports is anchored at once, so on a normal site nothing
   is waiting; with it empty, writes are batched: one anchor covers every
   record since the last, taken when the next token comes. The bounds sit in
   the open service, so a closed caller cannot wear the NV. An empty bucket
   is itself written to the ledger and shown by the verifier.

   From the gateway bucket only `call_started` is anchored. Every other
   gateway record (decisions, approvals, edits, refusals, control
   proposals) is anchored through the shared bucket, batched like the
   witness. The next `call_started` anchor takes the gateway head and so
   covers every gateway record before it; a flood of refusals cannot spend
   the tokens a bus write needs. The cost: while the shared bucket is
   empty, a gateway record after which nothing reaches the bus stays in the
   window until the next token or the next `call_started`.

   At the first table this lets the gateway begin one bus write about every
   53 minutes sustained, with 20 in reserve. That is a consequence of the
   table, not a separate limit, and it is the first figure to revisit when
   a site with an agent writing to a process exists.

6. **The service is open and holds the TPM; journal writers do not.** It is
   a separate service of this repository, beside `tactiq-stop`, not a mode
   of it: the stop service must fail closed and the gateway depends on it; a
   fault of the anchor service must not reach it. It takes heads over a
   local socket. TactiQ Edge stays closed and gets no TPM access; everything
   needed to check a journal is open, per the open/closed boundary DC-2.

7. **A recording journal never stops because anchoring failed.** If the
   service is down, refuses, or the TPM fails, the witness (and any journal
   that records rather than acts) keeps writing and appends an
   `anchor_failed` record (reason, last anchored `seq`); the service, on its
   side, ledgers what it could not take. A witness that stopped recording
   because the TPM was busy would lose the evidence the anchor exists to
   keep. The verifier reports records after the last anchor as not covered,
   with the failure records that explain why. The gateway is the opposite
   case, decision 12.

8. **A check is a receipt, in the form of the stop receipt.** The verifier
   draws a nonce; the device answers with the ledger, `TPM2_NV_Certify` of
   the index and an AK quote over the measured PCRs, both over that nonce,
   both in one TPM boot (`resetCount` and `restartCount` equal, DDR-007).
   The quote is what says that the measured build was running when the
   value was certified; the cartridge and model hashes a journal records are
   the writer's own word until the quote selection covers PCR 11. The
   verifier replays each journal's chain, the ledger, and the NV value, and
   reports per journal: records covered; records after the last anchor; the
   first record where journal, ledger and TPM part, if any.

   A record counts as covered only by an `anchor` entry whose extend the
   certified NV value includes. The untaken last entry of decision 3 covers
   nothing: whoever holds the storage can append one ledger line, and the
   TPM has not seen it. Records it names are reported after the last
   anchor.

   The receipt (`TQAR`) is the stop receipt's container under its own
   magic. Its bundle holds the anchor state (tag `0x0007`: the ledger's
   length and SHA-256), the certify and the nonce; the ledger travels beside
   it as a file, since years of anchors do not fit a bundle. The certify's
   qualifying data is SHA-256(`"tactiq-anchor/certify/v1\0"` || anchor state
   || nonce), the quote's SHA-256(`"tactiq-anchor/quote/v1\0"` || message),
   so neither an agent envelope nor a stop receipt passes as one; the
   message counter is the number of anchors in the ledger. The service makes
   it without its lock: it reads the ledger, has the TPM certify, reads the
   ledger again, and starts over if the two reads differ.

9. **A change of owner keeps the index and seals the period.** The device is
   handed to a new operator by changing the owner, endorsement and lockout
   authorizations, which leaves NV indexes in place, never by
   `TPM2_Clear`, which would remove the index and the history with it. At
   handover a receipt is taken and given to both parties: the outgoing owner
   keeps the proof of its period, the incoming one the value its period
   starts from. Who keeps the journals of the earlier period belongs to the
   ownership transfer design; this record fixes only that the anchor
   survives it.

10. **The agent reaches neither the journals nor the anchor socket.** An
    assertion in tactiq-os-selinux: no AI agent domain writes a witness,
    gateway or memory journal or the anchor ledger, or connects to the
    anchor socket; only the anchor service's domain uses the index. With a
    module per rule in `tests/neverallow/`, so a policy change that lets an
    agent reach them fails CI. No evaluation of an agent is read from a
    record the agent can reach.

11. **A used approval is held by the gateway's epoch.** On each start the
    gateway asks the anchor service for an epoch; the gateway has no TPM
    access (decision 6). The service increments the gateway's NV counter
    (`0x01500019`, defined by the owner at provisioning like decision 1)
    once, ledgers an `epoch` entry, and returns the value read; that value
    is the gateway's epoch. Grants come from a third bucket of the service,
    at the gateway epoch share (6 a day at the first table), burst 3, and
    only to the gateway's identity (decision 16). With the bucket empty the
    service refuses and the gateway does not start: a gateway that restarts
    faster than the bucket allows is a failed unit, and the NV is not the
    thing that pays for it.
    An approval is bound to the epoch (with the device, the exact action and
    target, and the gateway policy version, as already written for the first
    slice), and the gateway keeps the set of approvals used in this epoch in
    memory. A restart gives a new epoch, in which every approval of an
    earlier one is void; a restored disk needs a restart, so it cannot bring
    a used approval back. An approval issued before a restart is not
    executed after it; the operator approves again. This is the rule already
    written for the gateway: after a restart the permitting conditions are
    checked anew, and an agent's interrupted work is not resumed. The counter
    follows DDR-006: counter type, not `orderly`, refused otherwise; with
    `no_da`, as the anchor index.

12. **A bus write is sealed before it is made, or not made.** Before writing
    to a process the gateway appends `call_started` to its journal and has
    the anchor service seal that record at once, from the gateway bucket,
    with no batching and no window. Only after the extend is confirmed does
    it write to the bus; then it appends `call_finished`. If there is no
    token, or the service or the TPM fails, the write is refused, with a
    reason, and the operator performs the action by hand as without an
    agent. An unsealed action on a plant is worse than an action not taken.
    A `call_started` without `call_finished` at the next start is reported
    as outcome unknown, as already written for the gateway. So the TPM holds
    every action the gateway began, and a journal that lost one fails to
    verify.

    No answer is a failure too. The gateway waits for the seal no longer
    than a deadline in its own configuration; a connection that is accepted
    and then stays silent past it is treated as a refusal, the write is not
    made, and the gateway appends `call_refused` with the reason `anchor
    timeout`. A client without a deadline would hang on a silent service,
    which is neither closed nor open. The deadline is set from the latency
    of a seal measured on the board (one extend and the ledger write); until
    that measurement exists there is no default, and a gateway with no
    deadline configured does not start. The service may still finish the
    extend after the gateway has given up, so the journal then holds a sealed
    `call_started` followed by `call_refused` for the same call, and at its
    next start the gateway reports that call as refused, not as outcome
    unknown, because no bus write follows a refusal.

13. **Order of writes to storage.** A journal line is durable (written and
    `fsync`ed) before its head is handed to the service; a ledger entry is
    durable before its extend; the gateway writes to the bus only after the
    extend is confirmed (decision 12). Without this order an honest power
    cut could lose a record the TPM already holds, and the verifier would
    report a cut journal where nobody cut anything. With it, a torn tail can
    only lie after the last head that was handed over.

14. **An extend made around the service is a break, shown, and the service
    goes on from it.** The index has an empty write authorization (decision
    1), so a process that reaches the TPM can extend it without the service
    and without a ledger entry. Unhandled, one such extend parts NV from the
    ledger for good: every later receipt is a mismatch, indistinguishable
    from an edited journal, and only the owner secret, by undefining the
    index and its history, would end it. So before each extend the service
    reads the index (`TPM2_NV_Read`, no NV write) and compares it with the
    replay of its `anchor` entries. If the value is neither that replay nor
    the replay without the last `anchor` entry (decision 3), the service
    ledgers a `note` of kind break with the value it read, and replays from
    that value on. The verifier checks anchors after the last break from
    the value the break names. Records covered only by anchors before the
    last break are reported as not covered, with the break as the reason,
    unless a receipt the verifier already holds, taken before the break,
    certified a value that covers them. A break is a finding, never a pass:
    a `note` is the service's word, and whoever holds the storage can write
    one too, re-anchor edited records after it and drop the anchors before
    it. Coverage after a break is reported from the break's value, which the
    verifier cannot tie to anything the TPM held before it, so a ledger with
    a break never yields a passing verdict.

    A device with a break returns to a verifiable state by closing the
    period, not by repairing it: take a receipt, keep it with the ledger as
    the record of the closed period, undefine the anchor index with the
    owner authorization, define it again (`tactiq-anchor define`) and start
    the service with a new, empty ledger. Records written from then on are
    covered from the initial value and pass; the closed period stays a
    finding. No command does this yet; it is done by hand. The procedure is
    shown end to end on swtpm (attest-appraise
    `tests/fixtures/anchor/make-period.sh`, tests `period::*`): the closed
    receipt verifies with its break and does not pass; after undefine and
    `define` the service starts on no ledger, its first anchor passes from the
    initial value, and the two receipts do not verify against each other's
    ledger. Moving the ledger aside without undefining the index is not
    enough: the service then ledgers a break against the old value at its
    first anchor. Besides the ledger the service's directory holds only its
    lock file.

15. **A bucket's level is recomputed from the ledger, by the TPM clock.**
    Each `anchor` entry names the bucket its token came from (`gateway` or
    `shared`; the bucket is not part of `A`), and each `anchor` and `epoch`
    entry carries the TPM clock read when it was
    made (`TPM2_ReadClock`: clock, `resetCount`, `restartCount`; no NV
    write). Before each spend the service replays the bucket over that
    bucket's entries in ledger order, starting full when the ledger was
    created, and refilling by the clock difference between entries and up
    to the clock now. A restart of the service or of the device therefore
    neither fills nor empties a bucket. The TPM clock runs only while the
    TPM is powered, so time switched off refills nothing. After a power
    loss without orderly shutdown the clock can read lower than a value
    already ledgered (`safe` 0); such a reading refills nothing, and the
    bucket refills again only once the clock passes the latest time it has
    seen, which can only lower the level. Levels are kept in integer units
    (a token is one day's milliseconds), so the level recomputed at start
    is exactly the level the service had.

16. **The service takes a journal's name from the caller, not from the
    request.** The service maps the identity of the peer on its socket
    (`SO_PEERCRED`, and the SELinux context where the policy is enforcing)
    to one journal name in its configuration, and refuses a head for any
    other name. Epoch requests are taken from the gateway's identity only.
    Otherwise any process that reaches the socket could anchor a head under
    the witness's name, and the verifier would report a forged witness
    journal that nobody forged. uid 0 is refused in the table: where SELinux
    does not separate them, every root process, the agent's included, would
    be that journal's writer, so each writer runs as its own user. One
    process holds ledger and index at a time: a second one that reconciled
    while the first runs would take the first one's extends for foreign
    ones and write a break.

## What holds, and what holds it

| Property | Held by |
|---|---|
| A covered record cannot be edited, on the device or on removed storage | TPM: the NV value, resettable only with the owner secret |
| Covered records cannot be cut off, nor the journal deleted or replaced by an older copy | TPM, the same |
| The index survives a change of owner | the handover procedure (decision 9); nothing in the TPM stops a `Clear` by the lockout holder |
| The measured build was running when the value was certified | TPM: the AK quote in the receipt, appraised against the reference |
| A used approval cannot be used again, after a restart or a restored disk | TPM: the gateway epoch counter (decision 11) |
| A bus write the gateway began cannot be erased from the record | TPM: sealed before the write, no window (decision 12) |
| Only writers and the service reach journals and the index | SELinux (decision 10); not on the development image, where `unconfined_t` reaches the TPM |
| NV is not worn out within the device life | the budget table, enforced per writer in code |
| Witness records written while the shared bucket is empty, before the next token | nothing: the window, shown as not covered |
| Control actions beyond the gateway share | nothing: they are refused, and done by hand |
| An extend made around the service | nothing in the TPM (empty write authorization); SELinux as above. Once made it is shown as a break (decision 14), and records anchored only before it lose their proof unless an earlier receipt covers them |
| NV budget, against a restart loop | the bucket levels recomputed from the ledger by the TPM clock (decision 15) |
| NV budget, against whoever rewrites the ledger between boots | nothing: a shorter ledger gives fuller buckets; the rewrite itself shows as a break at the next extend |
| A head anchored under another journal's name | the service, by the caller's identity (decision 16); SELinux as above |
| Bucket levels, against the owner setting the TPM clock forward (`TPM2_ClockSet`) | nothing in the service: it gives tokens early; the owner secret is off the device |
| The index cleared (`TPM2_Clear`) or defined again | not prevented (decision 9 forbids it by procedure); the service sees an index at its initial value under a ledger that expects more and refuses to go on, rather than writing a break; a new ledger begins, the old one with its last receipt is the record of the earlier period |
| Wall time of a record | nothing yet: trusted time is a separate open item; an anchor is where TPM time will attach |

## Not closed

- **The window, for recording journals.** With tokens available it is the
  time between a write and its extend; with the shared bucket empty, until
  the next token. The gateway has no window (decision 12). Whoever cuts the
  power and then holds the storage can drop or change records in it. The
  power cut itself is not hidden: the next receipt shows a higher
  `resetCount`, and the journal a torn tail if the cut was mid-write.
- **The endurance figure.** 500 000 is unconfirmed for the SLB9670, and the
  SLB9672 planned for Box needs its own figure from the datasheet before the
  table is fixed for it.
- **The evidence crop "signed at capture".** The requirement written for the
  witness reads that a crop is signed by the device key at the moment it is
  taken. Under this design a crop is bound through its hash in the record and
  sealed when that record is anchored: at once while tokens remain, later
  when they do not. The requirement is to be restated in those terms.
- **Time.** Records carry `boot_id` and monotonic time; a receipt carries the
  TPM clock. The three times of an observation (taken, arrived, used) are a
  separate item.
- **Write authorization of the index.** Decision 14 makes an extend around
  the service visible; it does not prevent one. Preventing it needs an
  index whose write is bound to the service: a policy on the index rather
  than a password, since a password kept on the device is read by the same
  root that could extend. That is a later record.
- **A journal started again.** Anchors of one journal name must rise in
  `seq` across the ledger. A journal deleted and begun again from `seq` 1
  leaves the earlier anchors pointing at records that no longer exist, and
  the verifier reports the journal as cut; that is the right answer for a
  deletion. There is no rotation of journals today; one would need an
  amendment, not an exception in the verifier.
- **The burst of the epoch bucket.** 3 is a guess at how many honest
  gateway restarts come close together (an update, a fault, a manual
  restart); like the shares, it changes by amendment once a site exists.

## Rejected

- **A signature on every record, by a key of the writer.** A new key and its
  registration, TPM access for a closed domain, a TPM operation per record;
  it does not catch a cut tail or a deleted journal; the signing would be
  closed.
- **Anchoring the head with an AK quote over it.** No NV wear, but the quote
  signs whatever head is on disk. After an edit on removed storage the writer
  resumes from the edited line and the next quote signs the forged history;
  older quotes are files beside the journal and go with it.
- **One extend per record.** 17 280 NV writes a day for one flapping witness
  point at the demonstration rate.
- **A fixed interval.** Leaves the most recent event, the one a person at the
  site has a reason to remove, unsealed for the whole interval on a quiet
  site where the NV could easily afford sealing it at once.
- **A PCR extended per record.** Lost on a power cut like the window, and any
  process can extend it.
- **An epoch alone for approvals, with no seal before the bus write.** It
  stops a used approval from being used again at almost no NV cost, but an
  action made and then cut from the journal within the window leaves no
  trace. A counter per approval caught that (the TPM count would exceed the
  journal's); decision 12 keeps that property and adds the refusal when the
  budget is spent.
- **One counter write per approval, as the only mechanism.** Ties the number
  of approvals a device can ever take to a guess about how often operators
  approve; a wrong guess wears the chip.
- **One bucket for every journal.** A flapping witness point would starve
  the gateway.
- **One index per journal.** Each would need its own budget; the shared
  ledger gives one value to certify and one budget to keep.

## To be shown before this record is marked accepted

On swtpm, in this repository's tests, the expected result stated before each
run, and each made to fail first by weakening the verifier:

1. Two journals anchored through the ledger verify against a fresh receipt.
2. One covered record edited, chain recomputed: mismatch at that record.
3. A journal cut after its last anchor but one: mismatch.
4. A journal replaced by an older copy of itself: mismatch.
5. A ledger entry written and the extend not done: accepted, reported.
6. The service down while the writer writes: `anchor_failed` records,
   records reported as not covered, no record lost.
7. One point flipping every 5 s for a simulated day: extends within the
   anchor share.
8. Certify and quote from different TPM boots: refused (as DDR-007).
9. The shared bucket drained by a flapping point: the gateway bucket is
   untouched, a gateway write is still sealed.
10. The gateway bucket empty: the bus write is refused, nothing reaches the
    bus, the refusal is in the journal.
11. A gateway `call_started` sealed, the journal then cut before it: the
    verifier finds the sealed action missing from the journal.
12. An approval used, the gateway restarted, the same approval presented:
    refused before the bus.
13. A ledger entry appended by hand after the last anchor, naming the head
    of an edited journal: the edited records reported as not covered, not
    as covered.
14. An extend made with tpm2-tools around the service: the next anchor
    ledgers a break; anchors after it are reported as covering from the
    break's value; records anchored only before it reported as not covered,
    with the break as the reason; the verdict is not a pass. A break written
    into the ledger by hand, followed by anchors of edited records, is not
    a pass either.
15. The service restarted with the shared bucket empty, and the device
    restarted (swtpm `Shutdown` and `Startup`): the bucket is still empty
    after each.
16. A request that names a journal: not a request (the protocol has no
    field for it). A uid not in the peer table: refused. A seal or an epoch
    from a peer the table does not allow: refused, nothing ledgered as an
    anchor or epoch, the counter unchanged.
17. Epochs requested faster than the epoch bucket allows: refused once it
    is empty, the counter not incremented by the refused requests.
18. A ledger entry written and the extend not done, then the service
    started again: the extend is finished, no break is written, and the
    verifier sees the whole ledger.
19. A service that accepts the gateway's connection and does not answer:
    past the configured deadline the bus write is refused, nothing reaches
    the bus, `call_refused` with `anchor timeout` is in the journal. The
    same with the seal made after the deadline: at the next start the
    gateway reports the call as refused, not as outcome unknown. A gateway with no deadline
    configured does not start.

Decision 13 (order of writes) is checked in the service by test 18 and by
a test whose extend is done but reported failed; that the writer `fsync`s
before handing its head is the witness's side (test 6, with the witness
change). A power cut between an `fsync` and the next step is not
simulated.

On the bench board, the witness in replay mode: anchors taken, a receipt
verified away from the device; an edit made to the journal, the verifier
refuses it. In tactiq-os-selinux: the assertion of decision 10 with its test
modules, CI green.

### Shown so far

Each with its expected result in the test, and each made to fail first by
weakening the check it rests on (the weakenings are listed in the pull
requests that added them).

| Test | Where | On |
|---|---|---|
| 1, 8 | `crates/attest-appraise/tests/anchor_receipt_swtpm.rs` | receipts from `tactiq-anchor` on swtpm (`fixtures/anchor/make.sh`) |
| 2, 3, 5, 11 | the same file, and `crates/attest-anchor/src/tests.rs` | the TPM's certified value; a computed value |
| 4, 13, 14 | `crates/attest-anchor/src/tests.rs` | a computed value |
| 7, 9, 10, 12, 14 to 18 | `crates/anchor/src/tests.rs` | the service on a fake TPM |
| 9, 10, 14, 15, 16, 17 | `tests/anchor-tpm/run.sh` (CI job `anchor-tpm`) | the service on swtpm, through its socket |
| decision 1: beside the bootloader's floor index; a seal in lockout | the same script | the service on swtpm |
| decision 6: `serve` runs only on a named TPM path, and a device only through the kernel resource manager | the same script, and `crates/anchor/src/tests.rs` | the service on swtpm; the check alone |

Not yet: test 6 and the writers' halves of 10 and 12 (the witness and the
gateway, tactiq-edge); test 19, which is the gateway's alone, and the board
measurement its deadline is set from; the bench board; the SELinux
assertion.
