#!/usr/bin/env bash
# tactiq-anchor on a software TPM, through its socket, with real peers.
#
#   bash tests/anchor-tpm/run.sh      # exit 0 when every expectation holds
#
# Needs swtpm, tpm2-tools, python3, coreutils, sudo (to speak as other users) and the
# built binary (cargo build -p anchor). Two system users stand in for the
# writers: daemon (uid 1) as the witness, nobody (uid 65534) as the gateway.
# The user running the script is in no peer table.
#
# Everything runs in a temporary directory against a fresh swtpm; nothing
# on the host TPM is touched. The value the index must hold after an anchor
# is computed here a third time, in Python from the text of DDR-008
# decision 2, independently of attest-anchor.
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
bin="$here/target/debug/tactiq-anchor"
[ -x "$bin" ] || { echo "build first: cargo build -p anchor"; exit 2; }
for u in daemon nobody; do id -u "$u" > /dev/null || { echo "user $u missing"; exit 2; }; done
sudo -n -u nobody true 2> /dev/null || { echo "needs sudo -u nobody without a password prompt"; exit 2; }

tmp=$(mktemp -d); chmod 755 "$tmp"; state="$tmp/swtpm"; mkdir -p "$state"
port=$((21000 + RANDOM % 20000))
cleanup() {
  [ -n "${srv:-}" ] && kill "$srv" 2> /dev/null
  kill "$(cat "$state/pid" 2> /dev/null)" 2> /dev/null
  rm -rf "$tmp"
}
trap cleanup EXIT
swtpm socket --tpm2 --tpmstate dir="$state" --server type=tcp,port="$port" \
  --ctrl type=tcp,port=$((port + 1)) --flags not-need-init,startup-clear \
  --daemon --pid file="$state/pid" || exit 2
sleep 1
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$port"
export TACTIQ_ANCHOR_DIR="$tmp/data" TACTIQ_ANCHOR_PEERS="$tmp/peers" TACTIQ_ANCHOR_RUN="$tmp/run"
mkdir -p "$tmp/data" "$tmp/run"; chmod 755 "$tmp/run"
sock="$tmp/run/anchor.sock"
printf '%s witness\n%s gateway seal epoch\n' "$(id -u daemon)" "$(id -u nobody)" > "$tmp/peers"

fail=0
ok()  { echo "ok    $1"; }
bad() { echo "FAIL  $1"; fail=1; }
expect() { local l=$1 want=$2 got=$3; if [ "$got" = "$want" ]; then ok "$l"; else bad "$l: got [$got], want [$want]"; fi; }
starts() { local l=$1 want=$2 got=$3; case "$got" in "$want"*) ok "$l";; *) bad "$l: got [$got], want [$want...]";; esac; }

# One request as a given user (or as ourselves with "-").
ask() {
  local who=$1 line=$2
  local py='import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode()+b"\n")
print(s.makefile().readline().strip())'
  if [ "$who" = "-" ]; then python3 -I -c "$py" "$sock" "$line"
  else sudo -n -u "$who" python3 -I -c "$py" "$sock" "$line"; fi
}
# Read to a file, then decode: a tool killed mid-command (by a broken pipe)
# leaves its session in a TPM without a resource manager.
hexof()   { od -An -v -tx1 "$1" | tr -d ' \n'; }
nv()      { tpm2_nvread 0x1500018 -C 0x1500018 --size 32 -o "$tmp/nv.bin" > /dev/null && hexof "$tmp/nv.bin"; }
counter() { tpm2_nvread 0x1500019 -C 0x1500019 --size 8 -o "$tmp/c.bin" > /dev/null && python3 -I -c 'import sys; print(int.from_bytes(open(sys.argv[1],"rb").read(),"big"))' "$tmp/c.bin"; }
# DDR-008 decision 2, again: A, then NV = SHA-256(NV || A).
extend_like_ddr() {
  python3 -I - "$@" <<'EOF'
import hashlib, sys
nv, j, ctx, seq, head = sys.argv[1:]
a = hashlib.sha256(b"tactiq-journal-anchor/1" + bytes([len(j)]) + j.encode()
                   + bytes.fromhex(ctx) + int(seq).to_bytes(8, "big") + bytes.fromhex(head)).digest()
print(hashlib.sha256(bytes.fromhex(nv) + a).hexdigest())
EOF
}
h() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
ZERO=$(printf '0%.0s' $(seq 64))
CTX=$(h cartridge-manifest)

serve_start() {
  "$bin" serve 2> "$tmp/serve.log" & srv=$!
  for _ in $(seq 50); do [ -S "$sock" ] && return 0; sleep 0.1; done
  echo "serve did not start:"; cat "$tmp/serve.log"; exit 2
}
serve_stop() { kill "$srv"; wait "$srv" 2> /dev/null; srv=; }

echo "== define"
"$bin" define > /dev/null || { echo "define failed"; exit 2; }
attrs=$(tpm2_nvreadpublic 0x1500018 | sed -n '/attributes:/,/value:/s/.*value: //p')
expect "anchor index defined, not yet written"   "0x40044" "$attrs"
starts "check on an empty ledger"                "index holds      $ZERO" "$("$bin" check | grep 'index holds')"

echo "== through the socket"
serve_start
H1=$(h witness-line-1)
expect "witness head, seq 1"                     "sealed" "$(ask daemon "head $CTX 1 $H1")"
want=$(extend_like_ddr "$ZERO" witness "$CTX" 1 "$H1")
expect "the TPM holds what DDR-008 decision 2 gives, from 32 zero bytes" "$want" "$(nv)"
expect "the same head again: a retry, answered" "sealed" "$(ask daemon "head $CTX 1 $H1")"
expect "a retry spent no extend"                 "$want" "$(nv)"
starts "same seq, another head"                  "refused" "$(ask daemon "head $CTX 1 $(h other)")"

c0=$(counter)
expect "gateway takes an epoch"                  "epoch $((c0 + 1))" "$(ask nobody epoch)"
expect "the counter is that epoch"               "$((c0 + 1))" "$(counter)"
starts "the witness may not take an epoch"       "refused" "$(ask daemon epoch)"
expect "and the counter did not move"            "$((c0 + 1))" "$(counter)"

G1=$(h gateway-call-started-1)
expect "gateway seals call_started"              "sealed" "$(ask nobody "seal $CTX 1 $G1")"
want=$(extend_like_ddr "$want" gateway "$CTX" 1 "$G1")
expect "the TPM holds it"                        "$want" "$(nv)"
starts "the witness may not seal"                "refused" "$(ask daemon "seal $CTX 2 $(h x)")"
starts "a uid not in the peer table"             "refused uid $(id -u)" "$(ask - "head $CTX 1 $H1")"
starts "a request that names a journal"          "refused" "$(ask daemon "head witness $CTX 2 $(h y)")"
starts "a second process on the same ledger"     "tactiq-anchor: " "$("$bin" check 2>&1 > /dev/null)"

echo "== an extend made around the service"
python3 -I -c 'import sys; open(sys.argv[2],"wb").write(bytes.fromhex(sys.argv[1]))' "$(h foreign)" "$tmp/foreign.bin"
tpm2_nvextend 0x1500018 -C 0x1500018 -i "$tmp/foreign.bin" || exit 2
foreign=$(nv)
H2=$(h witness-line-2)
expect "next witness head"                       "sealed" "$(ask daemon "head $CTX 2 $H2")"
expect "the ledger has the break, with the value read" "note break $foreign" "$(grep '^note break' "$tmp/data/ledger")"
expect "and goes on from it"                     "$(extend_like_ddr "$foreign" witness "$CTX" 2 "$H2")" "$(nv)"

echo "== the gateway bucket (20 at once)"
n=0; for s in $(seq 2 21); do [ "$(ask nobody "seal $CTX $s $(h g$s)")" = sealed ] && n=$((n + 1)); done
expect "nineteen more seals after the first"     "19" "$n"
before=$(nv)
starts "the next seal is refused"                "refused no token" "$(ask nobody "seal $CTX 22 $(h g22)")"
expect "and nothing was extended"                "$before" "$(nv)"
expect "the bucket running empty is in the ledger once" "1" "$(grep -c '^note empty gateway' "$tmp/data/ledger")"
serve_stop

echo "== after the service"
out=$("$bin" check)
starts "check: index in step"                    "index            InStep" "$(echo "$out" | grep '^index  ')"
starts "check: names of both indexes match their definitions" "name 0x1500018       " "$(echo "$out" | grep 'name 0x1500018' | grep 'matches')"
printf 'anchor shared wit' >> "$tmp/data/ledger"
starts "a torn ledger tail is cut"               "torn tail cut    17 bytes" "$("$bin" check | grep 'torn tail')"
serve_start
expect "seal refused after a restart: the bucket stayed empty" "refused no token in the gateway bucket" "$(ask nobody "seal $CTX 22 $(h g22)")"
serve_stop

echo "== the index cleared and defined again"
tpm2_nvundefine 0x1500018 -C o || exit 2
"$bin" define > /dev/null || exit 2
starts "the service refuses a ledger the index no longer holds" "tactiq-anchor: the anchor index is at its initial value" "$("$bin" check 2>&1 > /dev/null)"

[ $fail -eq 0 ] && echo "all expectations held" || echo "SOME EXPECTATIONS FAILED"
exit $fail
