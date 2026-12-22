# A stop receipt you can check yourself

Answers of `tactiq-stop` from a Radxa ROCK 5A bench board, `TACTIQ-BENCH-001`,
and everything needed to check them away from the device, offline, without
trusting this repository's word for the key.

An AI agent that checks this sample for you follows `AGENTS.md` in this
directory: the same steps, with expected output and rules for its report.

There are two, made on two versions of the stop counter. `cnt` (2 November
2026) is the current one and is checked with the verifier on `main`. `loto3`
(28 October 2026) was made before the counter moved off the TPM owner
hierarchy (#29) and is checked with the verifier of that version, `b9874bf`;
see "The earlier receipt" below.

The question it answers is the fifth of Imran Siddique's in "Who checks the
kill switch?" (20 October 2026): how does someone check, today, that the agent
is still stopped? Here the verifier picks a nonce, the device answers it with
two TPM signatures, and the check runs on the verifier's machine.

## Files

| File | What it is |
|---|---|
| `nonce-cnt-20261102.txt` | The challenge, 32 bytes in hex, drawn on the verifier's PC with `tactiq-stop-verify nonce` before the board was asked. |
| `receipt-cnt-20261102.tqsr` | The board's answer: `tactiq-stop status <nonce>`, carried back on a USB drive. A TQSR receipt: the stop record, the TPM's `NV_Certify` of the stop counter and the AK quote over PCR 0, 1 and 8. |
| `pcr-ref-cnt-20261102.json` | The expected PCR values of the build that answered (development image `cnt`, built from tactiq-os `8fa65ff`, merged as `c48a8cb`, with tactiq-attest `101b7a7`, slot B), made by `mk-pcr-reference.py`. |
| `nonce-loto3.txt`, `receipt-loto3.tqsr`, `pcr-ref-op1-20261028.json` | The earlier receipt, the same kinds of file (development image `op1`, slot A). |

sha256, also in `SHA256SUMS` in this directory
(`cd docs/stop-sample && sha256sum -c SHA256SUMS`):

```
9dc5c0c669937473a7e431794f0576f44585ed5939ed935fb4ee6cf19fba783a  receipt-cnt-20261102.tqsr
725582e9c98d921def40cdbada33ad3701f2bed4450a95aa4dea909ca9a180b2  nonce-cnt-20261102.txt
3ba34156533337defd8a8d29f5554f1f86853fbae87430feac3a75a922f38446  pcr-ref-cnt-20261102.json
4915c4b5ec936bf5a34e19cace937c24fa19e89b66f0095f6ba61e5442b1d10a  receipt-loto3.tqsr
8c0a4c81beaf9e24ea61380ec46bab49c9c652fbdb7db3158c78e753670618c6  nonce-loto3.txt
6aa5396063dc414c4f23a0a2e305076ca6c1a7138be5aa3e500b1ef4187933f5  pcr-ref-op1-20261028.json
```

These hashes are in this repository, next to the files they name: they
catch a file changed without its hash, not a change made to both. A receipt
changed together with its hash is still refused by the verifier in step 3,
as long as the verifier itself is unchanged.

The AK is not in this directory. You take it from the device's signed
registration record, published with TactiQ OS v2.1.0-rc14.

## Run it

You need Rust, OpenSSL 3, Python 3, curl, sha256sum and tpm2-tools (for
the release script; no TPM). Run the steps from the root of this repository. Network: the GitHub
release, pki.infineon.com, tactiqedge.com/proof, and crates.io for the
cargo builds (versions pinned in `Cargo.lock`).

1. The AK registration, from the release:

   ```
   mkdir -p /tmp/stop-sample-rel && cd /tmp/stop-sample-rel
   for f in verify-l3-rc14.sh SHA256SUMS release-root-r2.pem rim-rock5a.json rim-rock5a.json.p7s l3-evidence-rc14.tar.gz; do curl -sSfLO https://github.com/revenue7-eng/tactiq-os/releases/download/v2.1.0-rc14/$f || echo "download failed: $f"; done
   sha256sum verify-l3-rc14.sh
   bash verify-l3-rc14.sh /tmp/stop-sample-rel
   sha256sum l3-evidence-rc14.tar.gz
   ```

   The script is `e5a9c27c7e09f7d974efb2de11338ac38e735b48f8de55f30d76ecf326b8c19f`.
   Given the directory, it reads the release files from it (without one
   it downloads them to a temporary directory and removes it), checks them
   against the release `SHA256SUMS`, takes the Infineon root and issuing CA from
   pki.infineon.com, and checks the registration record's signature, the EK
   chain to Infineon and the AK name in the record. Expect
   `PASS: 92   FAIL: 0   NOT ESTABLISHED: 11`. The lines that matter here
   are `record CMS`, `record signer is the leaf` and `AK name equals
   record`; the `NOT ESTABLISHED` lines are not passes. The archive is
   `a6597d31cbe62ce1582df353e8e339e081ba8e6b59929612bd09691d91657684`.

2. The AK public area, out of the signed record:

   ```
   tar -xzf l3-evidence-rc14.tar.gz
   cd -
   (cd tools/registrar && cargo build --release)
   tools/registrar/target/release/tactiq-registrar verify \
     --record /tmp/stop-sample-rel/l3-evidence-rc14/registration-TACTIQ-BENCH-001-rc14.json \
     --root /tmp/stop-sample-rel/l3-evidence-rc14/infineon-root.crt \
     --sig /tmp/stop-sample-rel/l3-evidence-rc14/registration-TACTIQ-BENCH-001-rc14.json.p7s \
     --release-root /tmp/stop-sample-rel/release-root-r2.pem \
     --emit-ak /tmp/stop-sample-rel/ak.pub
   ```

   `release-root-r2.pem` must have the sha256 fingerprint
   `8E:10:04:1E:BB:FC:CB:A0:36:62:1B:2E:45:36:87:D2:9A:50:D7:15:65:F2:99:CB:41:28:B4:CE:B9:65:FF:E8`
   (`openssl x509 -in /tmp/stop-sample-rel/release-root-r2.pem -noout -fingerprint -sha256`).
   The same fingerprint is published at https://tactiqedge.com/proof, a
   channel other than GitHub; compare it there too. The AK file is
   `7305eb2f5c44527681eefff026fcfbd86a98ecbe0565a2b12c721ecd3d4a04bd`.

3. The receipt:

   ```
   (cd tools/stop-verify && cargo build --release)
   tools/stop-verify/target/release/tactiq-stop-verify check docs/stop-sample/receipt-cnt-20261102.tqsr \
     --ak /tmp/stop-sample-rel/ak.pub --device TACTIQ-BENCH-001 \
     --pcr-ref docs/stop-sample/pcr-ref-cnt-20261102.json --slot B \
     --nonce $(cat docs/stop-sample/nonce-cnt-20261102.txt)
   ```

   Expected:

   ```
   receipt     docs/stop-sample/receipt-cnt-20261102.tqsr (650 bytes)
   device      TACTIQ-BENCH-001
   ak          name 000b35c0941662473b6dc78ce636d83dfcaf1bbdfa68bb69121dd9b3c0b414df0a0a
   build       PCR 0, 1, 8 equal to docs/stop-sample/pcr-ref-cnt-20261102.json, slot B
   fresh       yes: answers nonce a652bb3f03696b4888dac0caa71d53ed726f203733fa06cb78f2b5f519ba9f44
   kind        status answer
   counter     8145 (odd), read and signed by the TPM
   policy      sha256 60e962b74b1bf258d0fe5f21b25cccfb288c9b6f7ab71550dd385b3ebe92063a
   basis       the counter is odd, as the TPM read it; in the build named above every call is refused at an odd counter
   VERDICT     STOPPED
   ```

   Exit 0 is stopped on the TPM's counter in an answer to this nonce; 3 is
   stopped on the stop service's word (even counter, no release found); 4 is
   stopped without a nonce (a 403 body, which proves what was said, not
   when); 2 running; 1 refused (the receipt was checked and is false); 5 not
   checked (the check did not run: a missing receipt file, AK or PCR
   reference, or wrong arguments). Only 0 is the claim this sample makes.

4. The check must be able to fail. Each of these gives `VERDICT REFUSED`:
   another nonce (`--nonce $(tools/stop-verify/target/release/tactiq-stop-verify nonce)`),
   the other slot (`--slot A`), another device id, or one byte of the receipt
   changed. `three-samples.sh` runs the published receipt, the published
   receipt with one byte changed and a missing receipt, and requires three
   different verdicts:

   ```
   AK=/tmp/stop-sample-rel/ak.pub bash docs/stop-sample/three-samples.sh
   ```

   Expected last line: `three-samples: PASS`. It builds the samples only
   from files whose sha256 equals `SHA256SUMS`; otherwise it prints
   `three-samples: NOT CHECKED` and exits 5 without running them.

## Check it without our verifier

`tactiq-stop-verify` is our program. The steps above tell you what it
prints, not that it checks what it should: a verifier with a check taken out
can print the same lines, `three-samples.sh` included. You do not have to
take its word. The receipt carries two TPM signatures, and OpenSSL checks
both under the AK of step 2 with none of our code. The layout is documented
in `crates/attest-stop/src/lib.rs` (receipt, stop record, qualifying data)
and `crates/attest-envelope/src/lib.rs` (signed message). Check that:

- the quote signature and the `NV_Certify` signature both verify under the AK;
- `evidence_hash` in the signed message equals the sha256 of the bundle;
- the quote's qualifying data is
  sha256(`"tactiq-stop/quote/v1\0"` then the message), and the certify's is
  sha256(`"tactiq-stop/certify/v1\0"` then the stop record, then the nonce);
- the certified index name is the stop counter's, and the certified value
  equals the counter in the message.

`cargo test` in `crates/attest-appraise` runs our tests of the same checks
against forged receipts. Those tests are ours too.

## The earlier receipt

`receipt-loto3.tqsr` was made on 28 October 2026 with the stop counter of
that version, an index the owner hierarchy writes. Since `3c57e1f` (#29) the
counter is defined with other attributes (auth write, auth read, no owner
bits) so that the owner authorization can be closed, and its TPM name changed
with them. The verifier on `main` computes the name of the new index, so it
refuses this receipt with `certifies a different NV index`, and the verifier at
`b9874bf` refuses `receipt-cnt-20261102.tqsr` the same way. Each refusal is
correct: a receipt is checked with the verifier of the version that made it.

```
git worktree add ../tactiq-attest-b9874bf b9874bf
(cd ../tactiq-attest-b9874bf/tools/stop-verify && cargo build --release)
../tactiq-attest-b9874bf/tools/stop-verify/target/release/tactiq-stop-verify check docs/stop-sample/receipt-loto3.tqsr \
  --ak /tmp/stop-sample-rel/ak.pub --device TACTIQ-BENCH-001 \
  --pcr-ref docs/stop-sample/pcr-ref-op1-20261028.json --slot A \
  --nonce $(cat docs/stop-sample/nonce-loto3.txt)
```

Expected: `counter 8129 (odd)`, `build ... slot A`, `VERDICT STOPPED`; with
another nonce, `--slot B`, another device id or one byte changed,
`VERDICT REFUSED`.

Between the two receipts the board's counters were recreated with the new
attributes. The stop counter was 8129 before and is 8145 after: a counter
defined again starts above the highest value a deleted counter held, so the
change cannot take the stop back to an earlier epoch.

## What a pass shows

- The TPM whose EK chains to Infineon, holding the AK registered in the signed
  record, read the stop counter at 8145 and signed that value (`NV_Certify`),
  bound to the stop record and to your nonce. That much the TPM says. The
  rest of this point is the rule of our software, not a statement of the TPM.
  An odd counter is a stop: the
  stop service refuses every tool call through the gateway while it is odd.
  An even counter lets calls through only with an operator's signed release
  for this device and that value; without one it is still a stop.
- The same AK quoted PCR 0, 1 and 8 equal to the reference. PCR 1 covers the
  kernel's devicetree, whose command line carries the dm-verity root hash of
  the root filesystem, where the gateway, the stop service and their SELinux
  policy live.
- The answer came after your nonce existed. A receipt from before cannot
  answer it.

## What it does not show

- **That the verifier is honest.** We wrote it. Its verdict is our program's
  reading of the receipt; "Check it without our verifier" is how to do
  without it.
- **What an odd counter means.** The TPM signed a number, 8145. That every
  call is refused while it is odd is a rule of the build named in the
  reference. The receipt does not show a call being refused.
- **Your own freshness.** The nonce of this sample was chosen by us, not by
  you. For you, the receipt shows that the TPM answered after we chose that
  value, not that the device is stopped at any time you can name. For a
  freshness claim of your own, choose a nonce with `tactiq-stop-verify
  nonce` and have the device answer it.
- **The release root, beyond its two channels.** The release root is our own
  self-signed certificate. Its fingerprint is pinned here and published at
  https://tactiqedge.com/proof; someone who controls both GitHub and that
  site can replace both.
- **When, within the window.** The nonce bounds the start; the end is when the
  receipt reached the verifier. The board has no network and no real-time
  clock, so it went by USB drive, minutes and not seconds, and dates on the
  board's files mean nothing. A verifier who needs a tighter bound sets it by
  its own clock.
- **The build is ours to name.** The reference was made by us from a
  development image that is not published, and the reference is not signed.
  Its PCR 1 and 8 differ from the signed manifest of v2.1.0-rc14, because it
  is another build. So you can check that the board
  ran the build this file names, not what is in that build. It is a
  development image: a release image carries no gateway yet, because it has
  no operator channel.
- **The boot loader is the root.** SPL measures the rest and is not itself
  measured or verified until the SoC's OTP key is fused, which it is not on
  this board. A replaced SPL could extend the same values.
- **Who can write the counter.** It is written with its own empty
  authorization, so any process with TPM access can trip it, which is the
  lockout rule, and nothing short of the operator's release makes an even
  counter pass calls. On this board the TPM owner authorization is still
  empty, so the owner can delete and define the index again; that ends at a
  higher value with no release, which is a stop. Closing the owner is done at
  provisioning and is not done here.
- **Which process asked.** The AK is also the agent's. The receipt proves what
  the TPM read; it does not prove that the stop service, and not another
  process with TPM access, asked for it. For a stop this is the safe side: an
  odd counter is the TPM's value, whoever asked.
- **A call already running.** The stop is checked when a call is admitted. A
  call admitted before the trip is not stopped. A later run on the same board
  measured it: the receipt said stopped, and the call admitted earlier still
  wrote to the process after that (tactiq-os,
  `measurements/stop-acceptance-board-20261222.md`, result 2).
- **The plant.** The receipt shows the gateway refusing. That a command did
  not reach equipment is a separate observation, not made here.
- **Ongoing.** This is one answer to one challenge. The mechanism answers as
  often as it is asked; nobody asks it on a schedule yet.
