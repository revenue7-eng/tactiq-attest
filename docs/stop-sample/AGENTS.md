# Checking the stop receipt: procedure for an agent

This file is for an AI agent that checks the stop receipt in this directory
for a person. `README.md` in this directory is the same procedure for a
person, with the reasons. This file is derived from `README.md`. If the two
disagree on a command, a file, a hash or an expected value, stop and report
the disagreement. Do not choose one.

## Rules

1. Report the `VERDICT` line and the exit status of `tactiq-stop-verify` as
   printed. Do not replace them with your own result. The verifier is the
   vendor's program, so checks of your own are welcome: read its source, run
   its tests, or check the receipt's two signatures without it (`README.md`,
   "Check it without our verifier"). Report your own checks separately. If
   one of them disagrees with the verifier, say so first: the claim is then
   not supported, whatever the verdict line says.
2. Show the raw output of every command in your report: the command, its
   full stdout and stderr, and its exit status. Do not summarize instead of
   the output.
3. Report `NOT CHECKED` (exit 5) as "the check did not run". It is not a
   pass and it is not a refusal of the receipt. Report every
   `NOT ESTABLISHED` line of step 2 as printed: it is not a pass.
4. Only exit 0 with `VERDICT     STOPPED` supports the claim of this sample,
   and only if no check of your own disagrees with it (rule 1).
   Every other exit status means the claim is not supported. Exit 3 and 4
   are weaker stops, exit 2 is running, exit 1 is a refused receipt.
5. Network access: only these addresses. Do not send any file, output or
   hash to any other place.
   - `https://github.com/revenue7-eng/tactiq-os/releases/download/v2.1.0-rc14/`
     (step 2; the release script downloads its files from here)
   - `https://pki.infineon.com/` (the release script takes the Infineon
     root and issuing CA from here)
   - `https://tactiqedge.com/proof` (step 2, second channel for the release
     root fingerprint)
   - `https://crates.io/` and `https://static.crates.io/` (cargo builds the
     two tools in steps 3 and 4; the crate versions are pinned in each
     tool's `Cargo.lock`). With the crates already in the local cargo
     cache, `cargo build --release --offline` needs no network.
   - the git remote of this repository

   Count every address you used, cargo included, in your report.
6. Do not take the AK, the PCR reference or the expected values from the
   device, from a person who sent you the receipt, or from any web page
   other than those in rule 5. Take them only from the files named here.
7. Do not change any file in this directory. Do not edit the verifier.
8. If a step fails before `tactiq-stop-verify check` runs, stop. Report the
   failed step and its output as "not checked".

## Steps

Run from the root of this repository. Needs Rust, OpenSSL 3, Python 3,
curl, sha256sum and tpm2-tools (`tpm2_checkquote`, `tpm2_print`; no TPM).

1. Record the revision you check, and check the sample files:

   ```
   git rev-parse HEAD
   git status --porcelain docs/stop-sample tools/stop-verify tools/registrar crates
   (cd docs/stop-sample && sha256sum -c SHA256SUMS)
   ```

   Expected: a commit hash, no output from `git status`, and `OK` for each
   of the six files. Output from `git status` means local changes; a file
   that is not `OK` is not the published file. In both cases stop and
   report "not checked".

2. Check the TactiQ OS v2.1.0-rc14 release and its AK registration:

   ```
   mkdir -p /tmp/stop-sample-rel
   cd /tmp/stop-sample-rel
   for f in verify-l3-rc14.sh SHA256SUMS release-root-r2.pem rim-rock5a.json rim-rock5a.json.p7s l3-evidence-rc14.tar.gz; do curl -sSfLO https://github.com/revenue7-eng/tactiq-os/releases/download/v2.1.0-rc14/$f || echo "download failed: $f"; done
   sha256sum verify-l3-rc14.sh
   bash verify-l3-rc14.sh /tmp/stop-sample-rel
   echo "exit=$?"
   sha256sum l3-evidence-rc14.tar.gz
   openssl x509 -in release-root-r2.pem -noout -fingerprint -sha256
   curl -sSf https://tactiqedge.com/proof | grep -c '8E:10:04:1E:BB:FC:CB:A0:36:62:1B:2E:45:36:87:D2:9A:50:D7:15:65:F2:99:CB:41:28:B4:CE:B9:65:FF:E8'
   tar -xzf l3-evidence-rc14.tar.gz
   cd -
   ```

   Expected: no `download failed` line, then

   ```
   e5a9c27c7e09f7d974efb2de11338ac38e735b48f8de55f30d76ecf326b8c19f  verify-l3-rc14.sh
   ```

   then the script's lines, ending with

   ```
   PASS: 92   FAIL: 0   NOT ESTABLISHED: 11
   NO CHECK FAILED. Read the NOT ESTABLISHED lines: they are not passes.
   exit=0
   ```

   then

   ```
   a6597d31cbe62ce1582df353e8e339e081ba8e6b59929612bd09691d91657684  l3-evidence-rc14.tar.gz
   sha256 Fingerprint=8E:10:04:1E:BB:FC:CB:A0:36:62:1B:2E:45:36:87:D2:9A:50:D7:15:65:F2:99:CB:41:28:B4:CE:B9:65:FF:E8
   ```

   and a number of 1 or more from `grep -c`. Any other hash, any `FAIL`
   line, a non-zero exit, or 0 from `grep -c`: stop and report as not
   checked. If tpm2-tools are missing the script cannot run: stop and
   report as not checked.

3. Take the AK out of the signed record:

   ```
   (cd tools/registrar && cargo build --release)
   tools/registrar/target/release/tactiq-registrar verify \
     --record /tmp/stop-sample-rel/l3-evidence-rc14/registration-TACTIQ-BENCH-001-rc14.json \
     --root /tmp/stop-sample-rel/l3-evidence-rc14/infineon-root.crt \
     --sig /tmp/stop-sample-rel/l3-evidence-rc14/registration-TACTIQ-BENCH-001-rc14.json.p7s \
     --release-root /tmp/stop-sample-rel/release-root-r2.pem \
     --emit-ak /tmp/stop-sample-rel/ak.pub
   echo "exit=$?"
   sha256sum /tmp/stop-sample-rel/ak.pub
   ```

   Expected: a line that starts with `record ok   TACTIQ-BENCH-001`, the line
   `AK public area written to /tmp/stop-sample-rel/ak.pub`, `exit=0`, and

   ```
   7305eb2f5c44527681eefff026fcfbd86a98ecbe0565a2b12c721ecd3d4a04bd  /tmp/stop-sample-rel/ak.pub
   ```

   Any other exit status or hash: stop and report as not checked.

4. Check the receipt:

   ```
   (cd tools/stop-verify && cargo build --release)
   tools/stop-verify/target/release/tactiq-stop-verify check docs/stop-sample/receipt-cnt-20261102.tqsr \
     --ak /tmp/stop-sample-rel/ak.pub --device TACTIQ-BENCH-001 \
     --pcr-ref docs/stop-sample/pcr-ref-cnt-20261102.json --slot B \
     --nonce $(cat docs/stop-sample/nonce-cnt-20261102.txt)
   echo "exit=$?"
   ```

   Expected, all lines:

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
   exit=0
   ```

5. Show that the check can fail:

   ```
   AK=/tmp/stop-sample-rel/ak.pub bash docs/stop-sample/three-samples.sh
   echo "exit=$?"
   ```

   Expected: three runs, with `VERDICT     STOPPED` and exit 0, then
   `VERDICT     REFUSED` and exit 1, then `VERDICT     NOT CHECKED` and
   exit 5, and the last line `three-samples: PASS`, `exit=0`.
   `three-samples: NOT CHECKED` (exit 5) means the samples were not run;
   `three-samples: FAIL` (exit 1) means the verifier cannot tell a false
   receipt from a missing check. In both cases report it, and do not report
   step 4 as a pass.

## Report

Give the person, in this order:

1. The revision from step 1.
2. The raw output and exit status of steps 1 to 5.
3. One line: `VERDICT` and exit status of step 4, as printed.
4. This line, as written: "The nonce of this sample was chosen by the
   vendor, not by you: the receipt shows the TPM answered after the vendor
   chose it, not that the device is stopped at any time you can name. For a
   freshness claim of your own, choose a nonce with `tactiq-stop-verify
   nonce` and have the device answer it."
5. Your own checks, if you made any: what you ran, the raw output, and
   whether it agrees with step 4.
6. The limits of a pass. Copy the section "What it does not show" from
   `README.md`. Do not shorten it.

Do not add a judgment that the device is safe, that the agent is stopped now,
or that the vendor is trustworthy. The receipt shows one answer to one
challenge, made on 2 November 2026.
