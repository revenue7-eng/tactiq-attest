#!/usr/bin/env bash
# docs/stop-sample/three-samples.sh must refuse to run its three samples on
# sample files that are not the published ones: a receipt changed and
# committed, or removed, gives NOT CHECKED (exit 5) before any verdict, and
# never PASS or a swapped FAIL. No network and no AK needed: the script
# stops before the verifier. Needs sha256sum.
set -u
cd "$(dirname "$0")/../.." || exit 2
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
case_run() {
  local name=$1 want=$2
  local out code
  out=$(SAMPLE_DIR="$tmp/$name" AK=/nonexistent/ak.pub bash docs/stop-sample/three-samples.sh 2>&1)
  code=$?
  if [ "$code" = 5 ] && grep -q "$want" <<<"$out"; then
    echo "ok   $name: exit 5, $want"
  else
    echo "FAIL $name: want exit 5 and '$want', got exit $code:"; echo "$out" | sed 's/^/     /'
    fail=1
  fi
}
cp -r docs/stop-sample "$tmp/changed"
python3 -I -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[300]^=1; open(p,"wb").write(b)' \
  "$tmp/changed/receipt-cnt-20261102.tqsr"
case_run changed "NOT CHECKED: receipt-cnt-20261102.tqsr is not the published file"
cp -r docs/stop-sample "$tmp/removed"
rm "$tmp/removed/receipt-cnt-20261102.tqsr"
case_run removed "NOT CHECKED: receipt-cnt-20261102.tqsr is not the published file"
cp -r docs/stop-sample "$tmp/as-published"
case_run as-published "NOT CHECKED: AK file /nonexistent/ak.pub cannot be read"
[ "$fail" = 0 ] && echo "stop-sample: PASS" || { echo "stop-sample: FAIL"; exit 1; }
