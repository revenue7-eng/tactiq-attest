#!/usr/bin/env bash
# A PCR that moves between the agent's PCR read and its quote (issue #62), on a
# software TPM, end to end: tactiq-agent, then tactiq-envelope-verify.
#
#   bash tests/pcr-race/run.sh      # exit 0 when every case holds
#
# Needs swtpm, tpm2-tools, python3 and the built binaries:
#   cargo build -p prover
#   cargo build --manifest-path tools/envelope-verify/Cargo.toml
# A tpm2_quote placed first in PATH extends PCR 9 before the first MOVES calls
# of the real one: the same order of events as IMA measuring a file there.
# Everything runs in temporary directories against a fresh swtpm; nothing on
# the host TPM is touched.
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
agent="$here/target/debug/tactiq-agent"
verify="$here/tools/envelope-verify/target/debug/tactiq-envelope-verify"
[ -x "$agent" ] || { echo "build first: cargo build -p prover"; exit 2; }
[ -x "$verify" ] || { echo "build first: cargo build --manifest-path tools/envelope-verify/Cargo.toml"; exit 2; }
real=$(command -v tpm2_quote) || { echo "tpm2_quote not found"; exit 2; }

tmp=$(mktemp -d); state="$tmp/swtpm"; mkdir -p "$state" "$tmp/bin" "$tmp/work" "$tmp/out"
trap 'kill "$(cat "$state/pid" 2>/dev/null)" 2>/dev/null; rm -rf "$tmp"' EXIT
. "$here/tests/lib/swtpm.sh" || exit 2
swtpm_start "$state" || exit 2
export TACTIQ_KEYS_DIR="$tmp/keys" TACTIQ_WORK_DIR="$tmp/work" TACTIQ_OUT_DIR="$tmp/out"
export TACTIQ_PCR_SPEC="sha256:0,1,2,3,4,5,6,7,8,9"
dev=TEST-PCR-RACE

cat > "$tmp/bin/tpm2_quote" <<EOF
#!/usr/bin/env bash
n=\$(cat "$tmp/calls"); echo \$((n + 1)) > "$tmp/calls"
if [ "\$n" -lt "\$MOVES" ]; then
  tpm2_pcrextend "9:sha256=\$(printf '%064x' \$((n + 1)))" || exit 1
fi
exec "$real" "\$@"
EOF
chmod +x "$tmp/bin/tpm2_quote"

fail=0
ok()  { echo "ok    $1"; }
bad() { echo "FAIL  $1"; fail=1; }
# attest MOVES: one cycle of the agent with PCR 9 moving before that many quotes.
attest() { rm -f "$tmp/out"/*; echo 0 > "$tmp/calls"; MOVES=$1 PATH="$tmp/bin:$PATH" "$agent" attest > "$tmp/a.out" 2>&1; }
# check_one LABEL: exactly one envelope, accepted against the PCRs as they are now.
check_one() {
  tpm2_pcrread "$TACTIQ_PCR_SPEC" -o "$tmp/pcrs.bin" > /dev/null || exit 2
  python3 -I - "$tmp/pcrs.bin" > "$tmp/ref.json" <<'EOF'
import json, sys
b = open(sys.argv[1], 'rb').read()
print(json.dumps({"format": "tactiq-pcr-reference/2", "bank": "sha256",
                  "pcr": {str(i): b[32 * i:32 * i + 32].hex() for i in range(10)}}))
EOF
  local m; m=$(ls "$tmp/out"/*.msg 2> /dev/null)
  [ "$(echo "$m" | grep -c .)" -eq 1 ] || { bad "$1: want one envelope, have: $(ls "$tmp/out")"; return; }
  if "$verify" check "${m%.msg}" --ak "$tmp/keys/ak.pub" --device "$dev" --pcr-ref "$tmp/ref.json" > "$tmp/v.out" 2>&1 \
    && grep -q '^VERDICT     ACCEPT' "$tmp/v.out"; then ok "$1"; else bad "$1"; cat "$tmp/v.out"; fi
}

"$agent" provision "$dev" > /dev/null || { echo "provision failed"; exit 2; }

echo "== no PCR moves"
attest 0 || { bad "attest failed"; cat "$tmp/a.out"; }
check_one "the envelope is accepted"
[ "$(cat "$tmp/calls")" -eq 1 ] && ok "one quote taken" || bad "quotes taken: $(cat "$tmp/calls")"
grep -q "PCRs changed" "$tmp/a.out" && bad "a change reported that did not happen" || ok "no change reported"

echo "== PCR 9 moves before the first two quotes"
attest 2 || { bad "attest failed"; cat "$tmp/a.out"; }
check_one "the envelope is accepted"
[ "$(cat "$tmp/calls")" -eq 3 ] && ok "three quotes taken" || bad "quotes taken: $(cat "$tmp/calls")"
[ "$(grep -c "PCRs changed" "$tmp/a.out")" -eq 2 ] && ok "both changes are in the log" || { bad "changes in the log"; cat "$tmp/a.out"; }

echo "== PCR 9 moves before every quote"
if attest 1000; then bad "attest reported success"; else ok "attest fails"; fi
[ -z "$(ls -A "$tmp/out")" ] && ok "no file of an envelope is left" || bad "files left: $(ls "$tmp/out")"
[ "$(cat "$tmp/calls")" -le 10 ] && ok "after $(cat "$tmp/calls") quotes" || bad "quotes taken: $(cat "$tmp/calls")"

[ $fail -eq 0 ] && echo "ALL HOLD" || echo "SOME FAILED"
exit $fail
