#!/usr/bin/env bash
# stop_nv_read sends TPM2_NV_Read through tpm2_send and parses the answer
# itself. On a fresh swtpm: it reads what tpm2_nvread reads, after each
# increment, and gives an error, never a value, once the index is gone.
# Needs swtpm, tpm2-tools, cargo.
set -u
cd "$(dirname "$0")/../.." || exit 2
tmp=$(mktemp -d); state="$tmp/swtpm"; mkdir -p "$state"
port=$((21000 + RANDOM % 20000))
cleanup() { kill "$(cat "$state/pid" 2> /dev/null)" 2> /dev/null; rm -rf "$tmp"; }
trap cleanup EXIT
swtpm socket --tpm2 --tpmstate dir="$state" --server type=tcp,port="$port" \
  --ctrl type=tcp,port=$((port + 1)) --flags not-need-init,startup-clear \
  --daemon --pid file="$state/pid" || exit 2
sleep 1
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$port"
cargo test -q -p attest-tpm --no-run 2> /dev/null || exit 2

fail=0
check() {
  if TACTIQ_EXPECT_STOP="$1" cargo test -q -p attest-tpm stop_nv_read_on_a_tpm -- --ignored --exact \
      tests::stop_nv_read_on_a_tpm > "$tmp/out" 2>&1; then
    echo "ok    $2"
  else
    echo "FAIL  $2"; sed 's/^/      /' "$tmp/out"; fail=1
  fi
}

tpm2_nvdefine 0x1500017 -C o -a "nt=counter|authread|authwrite" > /dev/null || exit 2
for n in 1 2 3; do
  tpm2_nvincrement 0x1500017 -C 0x1500017 || exit 2
  want=$(tpm2_nvread 0x1500017 -C 0x1500017 --size 8 | od -An -tx1 | tr -d ' \n')
  check "$want" "after increment $n: tpm2_send read equals tpm2_nvread ($want)"
done
tpm2_nvundefine 0x1500017 -C o || exit 2
check none "index gone: an error, not a value"
exit $fail
