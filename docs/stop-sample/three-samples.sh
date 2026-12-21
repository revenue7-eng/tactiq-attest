#!/usr/bin/env bash
# The check must give three different answers: the published receipt, the
# published receipt with one byte changed, and a check that cannot run.
# Run from the root of the repository, with AK set to the AK taken from the
# signed registration record (AGENTS.md, step 3). Prints the raw output of
# each run.
#
# Exit status: 0 PASS (three different verdicts as expected), 1 FAIL (the
# verifier gave a wrong verdict), 5 NOT CHECKED (the samples were not run:
# a sample file is not the published one, or the AK or the verifier is
# missing). The samples are built only from files whose sha256 equals
# SHA256SUMS in the sample directory, so a changed or removed receipt in
# the tree cannot swap the roles of the true and the changed sample.
set -u

V=tools/stop-verify/target/release/tactiq-stop-verify
S=${SAMPLE_DIR:-docs/stop-sample}
AK=${AK:-}
R=receipt-cnt-20261102.tqsr
N_FILE=nonce-cnt-20261102.txt
P=pcr-ref-cnt-20261102.json

not_checked() { echo "three-samples: NOT CHECKED: $1"; exit 5; }

for f in "$R" "$N_FILE" "$P"; do
  want=$(awk -v f="$f" '$2 == f { print $1 }' "$S/SHA256SUMS" 2> /dev/null)
  [ -n "$want" ] || not_checked "$f is not listed in $S/SHA256SUMS"
  got=$(sha256sum "$S/$f" 2> /dev/null | cut -d' ' -f1)
  [ "$got" = "$want" ] || not_checked "$f is not the published file (sha256 ${got:-missing}, SHA256SUMS $want)"
done
[ -n "$AK" ] && [ -r "$AK" ] || not_checked "AK file ${AK:-(AK not set)} cannot be read"
[ -x "$V" ] || not_checked "verifier $V is not built (cd tools/stop-verify && cargo build --release)"

N=$(cat "$S/$N_FILE")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cp "$S/$R" "$T/published.tqsr" || not_checked "cannot copy $S/$R"
cp "$S/$R" "$T/changed.tqsr" || not_checked "cannot copy $S/$R"
python3 -I -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[300]^=1; open(p,"wb").write(b)' \
  "$T/changed.tqsr" || not_checked "cannot build the changed sample"
cmp -s "$T/published.tqsr" "$T/changed.tqsr" && not_checked "the changed sample equals the published one"

fail=0
run() {
  local name=$1 want_code=$2 want_verdict=$3 receipt=$4 out code
  echo "=== $name"
  echo "\$ $V check $receipt --ak $AK --device TACTIQ-BENCH-001 --pcr-ref $S/$P --slot B --nonce $N"
  out=$("$V" check "$receipt" --ak "$AK" --device TACTIQ-BENCH-001 --pcr-ref "$S/$P" --slot B --nonce "$N" 2>&1)
  code=$?
  echo "$out"
  echo "exit=$code"
  if [ "$code" != "$want_code" ] || ! grep -qx "VERDICT     $want_verdict" <<<"$out"; then
    echo "three-samples: $name: want exit $want_code and VERDICT $want_verdict"
    fail=1
  fi
}

run "published receipt" 0 "STOPPED" "$T/published.tqsr"
run "one byte changed" 1 "REFUSED" "$T/changed.tqsr"
run "no receipt file" 5 "NOT CHECKED" "$T/absent.tqsr"

if [ "$fail" = 0 ]; then
  echo "three-samples: PASS"
else
  echo "three-samples: FAIL"
  exit 1
fi
