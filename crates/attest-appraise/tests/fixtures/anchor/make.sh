#!/usr/bin/env bash
# Make the anchor receipt fixtures from a fresh swtpm, with tactiq-anchor of
# this tree. Rerun it to see the bytes come from where the tests say they do;
# the signatures differ from run to run (a new AK each time), the verdicts of
# anchor_receipt_swtpm.rs must not.
#
#   cargo build -p anchor
#   bash crates/attest-appraise/tests/fixtures/anchor/make.sh
#
# Needs swtpm, swtpm_ioctl, tpm2-tools, python3, and sudo to speak as two
# other users (daemon as the witness, nobody as the gateway), as
# tests/anchor-tpm/run.sh does.
#
# Writes into this directory:
#   ak.pub, other-ak.pub      TPM2B_PUBLIC of the AK (0x81010100) and of a
#                             second AK of the same TPM (0x81010101)
#   witness.jsonl             six records in the witness's line form
#   gateway.jsonl             three records
#   good.tqar(.ledger)        witness anchored through 5, gateway sealed
#                             through 3; nonce N1
#   untaken.tqar(.ledger)     the same ledger plus one anchor line for
#                             witness 6 whose extend was never done; N2
#   forge-control.tqar        an AK holder's honest assembly; must pass (N3)
#   forge-boots.tqar          certify in one TPM boot, quote in the next (N3)
#   forge-key.tqar            certify signed by the second AK (N3)
#   forge-index.tqar          certify of the gateway epoch counter (N3)
#   forge-domain.tqar         quote in the stop receipt's domain (N3)
#   forge-counter.tqar        a message counting 99 anchors (N3)
#   forge-stale.tqar          a certify made for N1, in an answer to N3
#   forge.ledger              the ledger the forgeries name
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../../.." && pwd)
bin="$root/target/debug/tactiq-anchor"
[ -x "$bin" ] || { echo "build first: cargo build -p anchor"; exit 2; }
sudo -n -u nobody true 2> /dev/null || { echo "needs sudo -u nobody: run 'sudo -v' first"; exit 2; }

N1=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
N2=a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5
N3=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a

tmp=$(mktemp -d); chmod 755 "$tmp"; state="$tmp/swtpm"; mkdir -p "$state"
port=$((21000 + RANDOM % 20000)); ctrl=$((port + 1))
cleanup() { [ -n "${srv:-}" ] && kill "$srv" 2> /dev/null; kill "$(cat "$state/pid" 2> /dev/null)" 2> /dev/null; rm -rf "$tmp"; }
trap cleanup EXIT
swtpm socket --tpm2 --tpmstate dir="$state" --server type=tcp,port="$port" \
  --ctrl type=tcp,port="$ctrl" --flags not-need-init,startup-clear --daemon --pid file="$state/pid"
sleep 1
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$port"
export TACTIQ_ANCHOR_DIR="$tmp/data" TACTIQ_ANCHOR_PEERS="$tmp/peers" TACTIQ_ANCHOR_RUN="$tmp/run"
export TACTIQ_KEYS_DIR="$tmp/keys" TACTIQ_AK_HANDLE=0x81010100
mkdir -p "$tmp/data" "$tmp/run" "$tmp/keys"; chmod 755 "$tmp/run"
printf 'TACTIQ-SWTPM-01\n' > "$tmp/keys/device_id"
printf '%s witness\n%s gateway seal epoch\n' "$(id -u daemon)" "$(id -u nobody)" > "$tmp/peers"
sock="$tmp/run/anchor.sock"

# The AK, as the agent makes it, and a second one. Without a resource
# manager every created object stays loaded: flush transients between steps.
fl() { tpm2_flushcontext -t > /dev/null; tpm2_flushcontext -s > /dev/null; }
tpm2_createek -c "$tmp/ek.ctx" -G ecc -u "$tmp/ek.pub" > /dev/null; fl
tpm2_createak -C "$tmp/ek.ctx" -c "$tmp/ak.ctx" -G ecc -g sha256 -s ecdsa -u "$here/ak.pub" -n "$tmp/ak.name" > /dev/null; fl
tpm2_evictcontrol -C o -c "$tmp/ak.ctx" 0x81010100 > /dev/null; fl
tpm2_createak -C "$tmp/ek.ctx" -c "$tmp/ak2.ctx" -G ecc -g sha256 -s ecdsa -u "$here/other-ak.pub" -n "$tmp/ak2.name" > /dev/null; fl
tpm2_evictcontrol -C o -c "$tmp/ak2.ctx" 0x81010101 > /dev/null; fl
"$bin" define > /dev/null

# Two journals in the witness's line form; heads printed as "journal seq head".
python3 -I - "$here" > "$tmp/heads" <<'EOF'
import hashlib, sys
d = sys.argv[1]
for name, n in (("witness", 6), ("gateway", 3)):
    prev, out = "0" * 64, []
    for seq in range(1, n + 1):
        line = '{"seq":%d,"prev":"%s","boot_id":"b-1","type":"%s","n":%d}' % (seq, prev, "state_change" if name == "witness" else "call_started", seq)
        prev = hashlib.sha256(line.encode()).hexdigest()
        out.append(line)
        print(name, seq, prev)
    open(f"{d}/{name}.jsonl", "w").write("\n".join(out) + "\n")
EOF
head_of() { awk -v j="$1" -v s="$2" '$1==j && $2==s {print $3}' "$tmp/heads"; }
CTX=$(printf cartridge-manifest | sha256sum | cut -d' ' -f1)

PY='import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode()+b"\n")
print(s.makefile().readline().strip())'
ask() { sudo -n -u "$1" python3 -I -c "$PY" "$sock" "$2"; }
"$bin" serve 2> "$tmp/serve.log" & srv=$!
for _ in $(seq 50); do [ -S "$sock" ] && break; sleep 0.1; done
for r in "daemon head $CTX 2 $(head_of witness 2)" "daemon head $CTX 5 $(head_of witness 5)" \
         "nobody seal $CTX 1 $(head_of gateway 1)" "nobody seal $CTX 3 $(head_of gateway 3)"; do
  set -- $r; who=$1; shift
  [ "$(ask "$who" "$*")" = sealed ] || { echo "not sealed: $r"; cat "$tmp/serve.log"; exit 1; }
done
kill "$srv"; wait "$srv" 2> /dev/null || true; srv=

"$bin" receipt "$N1" "$here/good.tqar" > /dev/null

# One anchor line written, its extend never done (power cut, decision 3).
cp "$tmp/data/ledger" "$tmp/ledger.honest"
python3 -I - "$tmp/data/ledger" "$CTX" "$(head_of witness 6)" <<'EOF'
import hashlib, sys
path, ctx, head = sys.argv[1:]
last = [l for l in open(path).read().splitlines() if l.startswith("anchor ")][-1].split(" ")
j, seq = "witness", 6
a = hashlib.sha256(b"tactiq-journal-anchor/1" + bytes([len(j)]) + j.encode() + bytes.fromhex(ctx)
                   + seq.to_bytes(8, "big") + bytes.fromhex(head)).hexdigest()
open(path, "a").write(" ".join(["anchor", "shared", j, ctx, str(seq), head, a] + last[7:10]) + "\n")
EOF
"$bin" receipt "$N2" "$here/untaken.tqar" > /dev/null
cp "$tmp/ledger.honest" "$tmp/data/ledger"

# An AK holder assembling receipts by hand.
cp "$tmp/data/ledger" "$here/forge.ledger"
F="python3 -I $here/forge.py"
$F certify "$here/forge.ledger" "$N3" "$tmp/c"
$F receipt "$here/forge.ledger" "$N3" "$tmp/c" "$here/forge-control.tqar"
$F receipt "$here/forge.ledger" "$N3" "$tmp/c" "$here/forge-domain.tqar" stop
$F receipt "$here/forge.ledger" "$N3" "$tmp/c" "$here/forge-counter.tqar" anchor 99
# A certify made for an earlier challenge, handed in as the answer to N3.
$F certify "$here/forge.ledger" "$N1" "$tmp/old"
$F receipt "$here/forge.ledger" "$N3" "$tmp/old" "$here/forge-stale.tqar"
$F certify "$here/forge.ledger" "$N3" "$tmp/k" 0x81010101
$F receipt "$here/forge.ledger" "$N3" "$tmp/k" "$here/forge-key.tqar"
$F certify "$here/forge.ledger" "$N3" "$tmp/i" 0x81010100 0x1500019
$F receipt "$here/forge.ledger" "$N3" "$tmp/i" "$here/forge-index.tqar"
# The certify of boot 1, a TPM reset, the quote of boot 2.
swtpm_ioctl --tcp 127.0.0.1:"$ctrl" -i > /dev/null
tpm2_startup -c
$F receipt "$here/forge.ledger" "$N3" "$tmp/c" "$here/forge-boots.tqar"

ls -l "$here"/*.tqar "$here"/*.ledger "$here"/*.jsonl "$here"/*.pub | awk '{print $5, $NF}'
