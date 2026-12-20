#!/usr/bin/env bash
# tactiq-anchor on a software TPM, through its socket, with real peers.
#
#   bash tests/anchor-tpm/run.sh      # exit 0 when every expectation holds
#
# Needs swtpm, tpm2-tools, python3, coreutils, sudo (to speak as other
# users) and the built binary (cargo build -p anchor). Two system users stand
# in for the writers: daemon (uid 1) as the witness, nobody (uid 65534) as
# the gateway. The user running the script is in no peer table.
#
# Everything runs in a temporary directory against a fresh swtpm; nothing
# on the host TPM is touched. The value the index must hold after an anchor
# is computed here a third time, in Python from the text of DDR-008
# decision 2, independently of attest-anchor. Every refusal is matched by
# its reason, not by the word "refused": a refusal for another reason (a TPM
# error, say) is a failure here.
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
bin="$here/target/debug/tactiq-anchor"
[ -x "$bin" ] || { echo "build first: cargo build -p anchor"; exit 2; }
for u in daemon nobody; do id -u "$u" > /dev/null || { echo "user $u missing"; exit 2; }; done
sudo -n -u nobody true 2> /dev/null || {
  echo "needs sudo -u nobody without a password prompt: run 'sudo -v' and start this again"; exit 2; }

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
has()    { local l=$1 want=$2 got=$3; case "$got" in *"$want"*) ok "$l";; *) bad "$l: got [$got], want [...$want...]";; esac; }

# One request as a given user (or as ourselves with "-").
PY='import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode()+b"\n")
print(s.makefile().readline().strip())'
ask() {
  if [ "$1" = "-" ]; then python3 -I -c "$PY" "$sock" "$2"
  else sudo -n -u "$1" python3 -I -c "$PY" "$sock" "$2"; fi
}
# Read to a file, then decode: a tool killed mid-command (by a broken pipe)
# leaves its session in a TPM without a resource manager.
hexof()   { od -An -v -tx1 "$1" | tr -d ' \n'; }
nv()      { tpm2_nvread 0x150001a -C 0x150001a --size 32 -o "$tmp/nv.bin" > /dev/null && hexof "$tmp/nv.bin"; }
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
ms() { date +%s%3N; }
ZERO=$(printf '0%.0s' $(seq 64))
CTX=$(h cartridge-manifest)

serve_start() {
  rm -f "$sock" # a socket file left by the last run would look ready before serve binds
  "$bin" serve 2> "$tmp/serve.log" & srv=$!
  for _ in $(seq 50); do [ -S "$sock" ] && return 0; sleep 0.1; done
  echo "serve did not start:"; cat "$tmp/serve.log"; exit 2
}
serve_stop() { kill "$srv"; wait "$srv" 2> /dev/null; srv=; }
serve_once() { timeout 10 "$bin" serve 2>&1 > /dev/null | tail -n 1; }

echo "== define, on a TPM where U-Boot already holds its rollback floor"
# The floor index as the tactiq-os bootloader defines it, at the handle it
# uses (patch 0010-boot-fit-refuse-a-configuration-below-a-rollback-flo).
floor() { tpm2_nvreadpublic 0x1500018 | sed -n '/attributes:/,/value:/s/.*value: //p'; }
tpm2_nvdefine 0x1500018 -C p -s 8 -a "nt=bits|ppwrite|ppread|authread|platformcreate" > /dev/null || exit 2
"$bin" define > /dev/null || { echo "define failed"; exit 2; }
expect "the bootloader's floor index is untouched" "0x40050021" "$(floor)"
attrs=$(tpm2_nvreadpublic 0x150001a | sed -n '/attributes:/,/value:/s/.*value: //p')
expect "anchor index defined, not yet written"   "0x2040044" "$attrs"
expect "check on an empty ledger"                "ledger expects   $ZERO" "$("$bin" check | grep 'ledger expects')"

echo "== the TPM path serve is given"
# Without the kernel resource manager a tool killed mid-command leaves a
# session or object in the TPM; a few of those and the TPM refuses every
# user, tactiq-stop included (decision 6). serve takes no default.
tcti_once() { env "$@" timeout 10 "$bin" serve 2>&1 > /dev/null | tail -n 1; }
has    "serve refuses without TPM2TOOLS_TCTI"    "TPM2TOOLS_TCTI is not set" "$(tcti_once -u TPM2TOOLS_TCTI)"
has    "serve refuses it empty"                  "TPM2TOOLS_TCTI is not set" "$(tcti_once TPM2TOOLS_TCTI=)"
has    "serve refuses the device without the resource manager" "not the kernel resource manager" "$(tcti_once TPM2TOOLS_TCTI=device:/dev/tpm0)"
has    "serve refuses device with no path"       "not the kernel resource manager" "$(tcti_once TPM2TOOLS_TCTI=device)"

echo "== through the socket"
serve_start
H1=$(h witness-line-1)
expect "witness head, seq 1"                     "sealed" "$(ask daemon "head $CTX 1 $H1")"
want=$(extend_like_ddr "$ZERO" witness "$CTX" 1 "$H1")
expect "the TPM holds what DDR-008 decision 2 gives, from 32 zero bytes" "$want" "$(nv)"
expect "the same head again: a retry, answered" "sealed" "$(ask daemon "head $CTX 1 $H1")"
expect "a retry spent no extend"                 "$want" "$(nv)"
expect "same seq, another head"                  "refused seq 1 is not after the last anchored seq 1" "$(ask daemon "head $CTX 1 $(h other)")"

c0=$(counter)
expect "gateway takes an epoch"                  "epoch $((c0 + 1))" "$(ask nobody epoch)"
expect "the counter is that epoch"               "$((c0 + 1))" "$(counter)"
expect "the witness may not take an epoch"       "refused witness may not take an epoch" "$(ask daemon epoch)"
expect "and the counter did not move"            "$((c0 + 1))" "$(counter)"

G1=$(h gateway-call-started-1)
expect "gateway seals call_started"              "sealed" "$(ask nobody "seal $CTX 1 $G1")"
want=$(extend_like_ddr "$want" gateway "$CTX" 1 "$G1")
expect "the TPM holds it"                        "$want" "$(nv)"
expect "the witness may not seal"                "refused witness may not seal" "$(ask daemon "seal $CTX 2 $(h x)")"
expect "a uid not in the peer table"             "refused uid $(id -u) is not in the peer table" "$(ask - "head $CTX 1 $H1")"
starts "a request that names a journal"          "refused want: head|seal" "$(ask daemon "head witness $CTX 2 $(h y)")"
has    "a second serve on the same ledger"       "is held by another tactiq-anchor process" "$(serve_once)"

# A writer that connects and says nothing must not hold up the gateway.
sudo -n -u daemon python3 -I -c 'import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(3)' "$sock" &
silent=$!; sleep 0.2
t0=$(ms); r=$(ask nobody "seal $CTX 2 $(h gateway-call-started-2)"); t1=$(ms)
expect "a seal behind a silent writer"           "sealed" "$r"
[ $((t1 - t0)) -lt 1000 ] && ok "answered in $((t1 - t0)) ms, under a second" || bad "a seal behind a silent writer took $((t1 - t0)) ms"
wait "$silent" 2> /dev/null
want=$(nv)

echo "== an extend made around the service"
python3 -I -c 'import sys; open(sys.argv[2],"wb").write(bytes.fromhex(sys.argv[1]))' "$(h foreign)" "$tmp/foreign.bin"
tpm2_nvextend 0x150001a -C 0x150001a -i "$tmp/foreign.bin" || exit 2
foreign=$(nv)
cp "$tmp/data/ledger" "$tmp/ledger.before"
has    "check, beside serve, sees it"            "holds $foreign, which the ledger does not give" "$("$bin" check | grep '^index  ')"
cmp -s "$tmp/data/ledger" "$tmp/ledger.before" && ok "and writes nothing to the ledger" || bad "check wrote to the ledger"
expect "nor to the index"                        "$foreign" "$(nv)"
H2=$(h witness-line-2)
expect "next witness head"                       "sealed" "$(ask daemon "head $CTX 2 $H2")"
expect "serve writes the break, with the value read" "note break $foreign" "$(grep '^note break' "$tmp/data/ledger")"
expect "and goes on from it"                     "$(extend_like_ddr "$foreign" witness "$CTX" 2 "$H2")" "$(nv)"

echo "== the gateway bucket (20 at once)"
n=0; for s in $(seq 3 20); do [ "$(ask nobody "seal $CTX $s $(h g$s)")" = sealed ] && n=$((n + 1)); done
expect "eighteen more seals after the first two" "18" "$n"
before=$(nv)
expect "the next seal is refused"                "refused no token in the gateway bucket" "$(ask nobody "seal $CTX 21 $(h g21)")"
expect "and nothing was extended"                "$before" "$(nv)"
expect "the bucket running empty is in the ledger once" "1" "$(grep -c '^note empty gateway' "$tmp/data/ledger")"
serve_stop

echo "== the TPM in dictionary-attack lockout"
# One wrong password on an index that counts, then the limit lowered to 1.
tpm2_nvdefine 0x15000f0 -C o -s 8 -a "authread|authwrite" -p right > /dev/null || exit 2
tpm2_nvwrite 0x15000f0 -C 0x15000f0 -P right -i /dev/zero > /dev/null 2>&1
tpm2_nvread 0x15000f0 -C 0x15000f0 -P wrong -s 8 > /dev/null 2>&1
tpm2_dictionarylockout -s -n 1 -t 7200 -l 86400 || exit 2
expect "the TPM is in lockout"                   "1" "$(tpm2_getcap properties-variable | awk '/inLockout/{print $2}')"
serve_start
before=$(nv)
expect "a witness head is still sealed"          "sealed" "$(ask daemon "head $CTX 900 $(h lockout)")"
expect "and the index moved"                     "$(extend_like_ddr "$before" witness "$CTX" 900 "$(h lockout)")" "$(nv)"
serve_stop
tpm2_dictionarylockout -s -n 32 -t 7200 -l 86400 || exit 2
tpm2_dictionarylockout -c || exit 2
tpm2_nvundefine 0x15000f0 -C o || exit 2

echo "== after the service"
out=$("$bin" check)
expect "check: index in step"                    "index            in step" "$(echo "$out" | grep '^index  ')"
has    "check: the anchor index name matches its definition" "0x150001a attributes 0x22040044, name " "$(echo "$out" | grep '0x150001a' | grep 'matches the definition')"
has    "check: the epoch counter name matches its definition" "0x1500019 attributes 0x22040014, name " "$(echo "$out" | grep '0x1500019' | grep 'matches the definition')"
printf 'anchor shared wit' >> "$tmp/data/ledger"
expect "check reports a torn ledger tail"        "torn tail        17 bytes" "$("$bin" check | grep 'torn tail')"
serve_start
expect "seal refused after a restart: the bucket stayed empty" "refused no token in the gateway bucket" "$(ask nobody "seal $CTX 21 $(h g21)")"
serve_stop
expect "serve cut the torn tail"                 "torn tail        0 bytes" "$("$bin" check | grep 'torn tail')"

echo "== the epoch counter defined orderly"
tpm2_nvundefine 0x1500019 -C o || exit 2
tpm2_nvdefine 0x1500019 -C o -a "nt=counter|authread|authwrite|no_da|orderly" > /dev/null || exit 2
tpm2_nvincrement 0x1500019 -C 0x1500019 || exit 2
has    "serve refuses to start"                  "0x1500019 has attributes 0x" "$(serve_once)"
has    "check refuses too"                       "0x1500019 has attributes 0x" "$("$bin" check 2>&1 > /dev/null)"
tpm2_nvundefine 0x1500019 -C o || exit 2
"$bin" define > /dev/null || exit 2

echo "== the index cleared and defined again"
tpm2_nvundefine 0x150001a -C o || exit 2
"$bin" define > /dev/null || exit 2
has    "check reports it, writing nothing"       "cleared: the anchor index is at its initial value" "$("$bin" check | grep '^index  ')"
has    "serve refuses a ledger the index no longer holds" "the anchor index is at its initial value" "$(serve_once)"

[ $fail -eq 0 ] && echo "all expectations held" || echo "SOME EXPECTATIONS FAILED"
exit $fail
