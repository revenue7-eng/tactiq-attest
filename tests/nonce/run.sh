#!/usr/bin/env bash
# The verifier's nonce in the agent's envelope, on a software TPM, end to end:
# tactiq-agent attest --nonce and run with TACTIQ_NONCE_FILE, then
# tactiq-envelope-verify check --nonce.
#
#   bash tests/nonce/run.sh      # exit 0 when every case holds
#
# Needs swtpm, tpm2-tools, python3 and the built binaries:
#   cargo build -p prover
#   cargo build --manifest-path tools/envelope-verify/Cargo.toml
# Everything runs in temporary directories against a fresh swtpm; nothing on
# the host TPM is touched.
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
agent="$here/target/debug/tactiq-agent"
verify="$here/tools/envelope-verify/target/debug/tactiq-envelope-verify"
[ -x "$agent" ] || { echo "build first: cargo build -p prover"; exit 2; }
[ -x "$verify" ] || { echo "build first: cargo build --manifest-path tools/envelope-verify/Cargo.toml"; exit 2; }

tmp=$(mktemp -d); state="$tmp/swtpm"; mkdir -p "$state"
port=$((21000 + RANDOM % 20000))
trap 'kill "$(cat "$state/pid" 2>/dev/null)" 2>/dev/null; rm -rf "$tmp"' EXIT
swtpm socket --tpm2 --tpmstate dir="$state" --server type=tcp,port="$port" \
  --ctrl type=tcp,port=$((port + 1)) --flags not-need-init,startup-clear \
  --daemon --pid file="$state/pid" || exit 2
sleep 1
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$port"
export TACTIQ_KEYS_DIR="$tmp/keys" TACTIQ_WORK_DIR="$tmp/work" TACTIQ_OUT_DIR="$tmp/out"
export TACTIQ_PCR_SPEC="sha256:0,1,2,3,4,5,6,7,8,9"
mkdir -p "$tmp/work" "$tmp/out"
dev=TEST-NONCE

fail=0
ok()  { echo "ok    $1"; }
bad() { echo "FAIL  $1"; fail=1; }
# accept LABEL ARGS...: the check must end in VERDICT ACCEPT, exit 0.
accept() { local l=$1; shift; if "$verify" check "$@" > "$tmp/v.out" 2>&1 && grep -q '^VERDICT     ACCEPT' "$tmp/v.out"; then ok "$l"; else bad "$l"; cat "$tmp/v.out"; fi; }
# refuse LABEL WANT ARGS...: exit 1 and WANT in the output.
refuse() { local l=$1 w=$2; shift 2; if "$verify" check "$@" > "$tmp/v.out" 2>&1; then bad "$l: accepted"; cat "$tmp/v.out"; elif grep -q -- "$w" "$tmp/v.out"; then ok "$l"; else bad "$l: refused for another reason"; cat "$tmp/v.out"; fi; }

"$agent" provision "$dev" > /dev/null || { echo "provision failed"; exit 2; }

# The reference: the PCR values of this swtpm, in the format mk-pcr-reference.py writes.
tpm2_pcrread "$TACTIQ_PCR_SPEC" -o "$tmp/pcrs.bin" > /dev/null || exit 2
python3 -I - "$tmp/pcrs.bin" > "$tmp/ref.json" <<'EOF'
import json, sys
b = open(sys.argv[1], 'rb').read()
print(json.dumps({"format": "tactiq-pcr-reference/2", "bank": "sha256",
                  "pcr": {str(i): b[32 * i:32 * i + 32].hex() for i in range(10)}}))
EOF
base=(--ak "$tmp/keys/ak.pub" --device "$dev" --pcr-ref "$tmp/ref.json")

n1=$(tpm2_getrandom --hex 32); n2=$(tpm2_getrandom --hex 32)

echo "== the agent refuses a nonce it cannot carry, before spending a counter"
for bad_nonce in "$(printf 'ab%.0s' $(seq 15))" "$(printf 'ab%.0s' $(seq 65))" "xyz"; do
  if "$agent" attest --nonce "$bad_nonce" > /dev/null 2>&1; then bad "nonce ${bad_nonce:0:12}...: accepted"; else ok "nonce of ${#bad_nonce} hex digits: refused"; fi
done
[ -z "$(ls -A "$tmp/out")" ] && ok "and wrote nothing" || bad "files written on refusal: $(ls "$tmp/out")"

echo "== an envelope bound to nonce N1"
"$agent" attest --nonce "$n1" > /dev/null || { echo "attest --nonce failed"; exit 1; }
s1="$tmp/out/$(cd "$tmp/out" && ls *.bundle | sed 's/\.bundle$//')"
[ -f "$s1.msg" ] && [ -f "$s1.bundle" ] && ok "written with its .bundle" || bad "no .bundle beside the envelope"
accept "checked with N1: accepted"                          "$s1" "${base[@]}" --nonce "$n1"
refuse "checked with N2: another challenge"   "another challenge" "$s1" "${base[@]}" --nonce "$n2"
refuse "checked without a nonce: refused"     "give --nonce"      "$s1" "${base[@]}"

echo "== the bundle cannot be swapped or dropped"
cp "$s1.bundle" "$tmp/b1"
python3 -I - "$s1.bundle" "$n2" <<'EOF'
import sys
p, n = sys.argv[1], bytes.fromhex(sys.argv[2])
b = open(p, 'rb').read()
open(p, 'wb').write(b[:6] + n)
EOF
refuse "N2 put into the file in place of N1"  "EvidenceBindingFail" "$s1" "${base[@]}" --nonce "$n2"
rm "$s1.bundle"
refuse "the .bundle removed"                  "EvidenceBindingFail" "$s1" "${base[@]}" --nonce "$n1"
cp "$tmp/b1" "$s1.bundle"
accept "restored: accepted again"                           "$s1" "${base[@]}" --nonce "$n1"

echo "== an envelope without a nonce"
rm -f "$tmp/out"/*
"$agent" attest > /dev/null || { echo "attest failed"; exit 1; }
s0="$tmp/out/$(cd "$tmp/out" && ls *.msg | sed 's/\.msg$//')"
[ ! -e "$s0.bundle" ] && ok "no .bundle written" || bad ".bundle written without a nonce"
accept "checked without a nonce: accepted"                  "$s0" "${base[@]}"
refuse "checked with N1: carries none"        "carries no nonce" "$s0" "${base[@]}" --nonce "$n1"

echo "== run: the nonce comes from TACTIQ_NONCE_FILE, read once at start"
# run_for SECONDS: run the service loop at a 1 s interval, then stop it.
run_for() { TACTIQ_INTERVAL_SECS=1 "$agent" run > "$tmp/run.out" 2>&1 & local p=$!; sleep "$1"; kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; }
rm -f "$tmp/out"/*
printf '%s\n' "$n1" > "$tmp/nonce"
TACTIQ_NONCE_FILE="$tmp/nonce" run_for 4
grep -q "verifier nonce from $tmp/nonce: 32 bytes" "$tmp/run.out" && ok "run names the nonce file" || { bad "run did not report the nonce"; cat "$tmp/run.out"; }
nmsg=$(ls "$tmp/out"/*.msg 2>/dev/null | wc -l); nb=$(ls "$tmp/out"/*.bundle 2>/dev/null | wc -l)
[ "$nmsg" -ge 2 ] && [ "$nmsg" -eq "$nb" ] && ok "$nmsg envelopes, each with its .bundle" || bad "envelopes $nmsg, bundles $nb"
for m in "$tmp/out"/*.msg; do
  st=${m%.msg}
  accept "run envelope $(basename "$st") checked with N1: accepted" "$st" "${base[@]}" --nonce "$n1"
  refuse "run envelope $(basename "$st") checked with N2"  "another challenge" "$st" "${base[@]}" --nonce "$n2"
done

echo "== run: no file at TACTIQ_NONCE_FILE, envelopes as before"
rm -f "$tmp/out"/* "$tmp/nonce"
TACTIQ_NONCE_FILE="$tmp/nonce" run_for 3
grep -q "no nonce file at $tmp/nonce" "$tmp/run.out" && ok "run says there is no nonce" || { bad "no such line"; cat "$tmp/run.out"; }
[ "$(ls "$tmp/out"/*.msg 2>/dev/null | wc -l)" -ge 1 ] && [ -z "$(ls "$tmp/out"/*.bundle 2>/dev/null)" ] && ok "envelopes written, no .bundle" || bad "unexpected files: $(ls "$tmp/out")"
s0="$tmp/out/$(cd "$tmp/out" && ls *.msg | head -n 1 | sed 's/\.msg$//')"
refuse "checked with N1: carries none"        "carries no nonce" "$s0" "${base[@]}" --nonce "$n1"

echo "== run: a malformed nonce file stops the unit before any envelope"
for content in "$(printf 'ab%.0s' $(seq 15))" "zz$(printf 'ab%.0s' $(seq 15))" ""; do
  rm -f "$tmp/out"/*
  printf '%s' "$content" > "$tmp/nonce"
  if TACTIQ_NONCE_FILE="$tmp/nonce" TACTIQ_INTERVAL_SECS=1 timeout 5 "$agent" run > "$tmp/run.out" 2>&1; then rc=0; else rc=$?; fi
  [ "$rc" -eq 1 ] && [ -z "$(ls -A "$tmp/out")" ] && ok "file of ${#content} chars: exit 1, nothing written" || { bad "file of ${#content} chars: exit $rc, files: $(ls "$tmp/out")"; cat "$tmp/run.out"; }
done

[ $fail -eq 0 ] && echo "ALL HOLD" || echo "SOME FAILED"
exit $fail
