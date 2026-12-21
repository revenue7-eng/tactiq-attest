#!/usr/bin/env bash
# The check must give three different answers: a true receipt, a receipt
# with one byte changed, and a check that cannot run. Run from the root of
# the repository, with AK set to the AK taken from the signed registration
# record (see AGENTS.md, step 3). Prints the raw output of each run.
set -u

V=tools/stop-verify/target/release/tactiq-stop-verify
S=docs/stop-sample
AK=${AK:?set AK to the ak.pub from tactiq-registrar verify --emit-ak}
N=$(cat "$S/nonce-cnt-20261102.txt")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

cp "$S/receipt-cnt-20261102.tqsr" "$T/changed.tqsr"
# flip one bit of byte 300 of the receipt copy
printf "$(printf '\\%03o' $(( $(od -An -tu1 -j300 -N1 "$T/changed.tqsr") ^ 1 )))" |
  dd of="$T/changed.tqsr" bs=1 seek=300 conv=notrunc status=none

fail=0
run() {
  local name=$1 want_code=$2 want_verdict=$3 receipt=$4
  echo "=== $name"
  echo "\$ $V check $receipt --ak $AK --device TACTIQ-BENCH-001 --pcr-ref $S/pcr-ref-cnt-20261102.json --slot B --nonce $N"
  out=$("$V" check "$receipt" --ak "$AK" --device TACTIQ-BENCH-001 \
        --pcr-ref "$S/pcr-ref-cnt-20261102.json" --slot B --nonce "$N" 2>&1)
  code=$?
  echo "$out"
  echo "exit=$code"
  if [ "$code" != "$want_code" ] || ! grep -qx "VERDICT     $want_verdict" <<<"$out"; then
    echo "three-samples: $name: want exit $want_code and VERDICT $want_verdict"
    fail=1
  fi
}

run "true receipt" 0 "STOPPED" "$S/receipt-cnt-20261102.tqsr"
run "one byte changed" 1 "REFUSED" "$T/changed.tqsr"
run "no receipt file" 5 "NOT CHECKED" "$T/absent.tqsr"

if [ "$fail" = 0 ]; then
  echo "three-samples: PASS"
else
  echo "three-samples: FAIL"
  exit 1
fi
