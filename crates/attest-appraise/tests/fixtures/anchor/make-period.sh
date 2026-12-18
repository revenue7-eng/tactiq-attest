#!/usr/bin/env bash
# Fixtures for DDR-008 decision 14, closing a period, end to end on swtpm.
#
# The witness anchors records 2 and 3. A process extends the anchor index
# around the service; the service, at the next anchor (record 5), ledgers
# the break and goes on. A receipt then closes the period. The procedure of
# decision 14 follows by hand: the ledger moved aside, the index undefined
# with the owner authorization, `tactiq-anchor define`, the service started
# on no ledger at all. The witness anchors record 7; a receipt of the new
# period follows.
#
# Needs swtpm, tpm2-tools, python3, and sudo to speak as daemon (the
# witness), as make.sh does.
#
# Writes into this directory:
#   period-ak.pub                 TPM2B_PUBLIC of the AK (0x81010100)
#   period-witness.jsonl          eight records in the witness's line form
#   period-closed.tqar(.ledger)   the closed period, with its break; N1
#   period-new.tqar(.ledger)      the new period; N2
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../../.." && pwd)
bin="$root/target/debug/tactiq-anchor"
[ -x "$bin" ] || { echo "build first: cargo build -p anchor"; exit 2; }
sudo -n -u daemon true 2> /dev/null || { echo "needs sudo -u daemon: run 'sudo -v' first"; exit 2; }

N1=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
N2=a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5

tmp=$(mktemp -d); chmod 755 "$tmp"; state="$tmp/swtpm"; mkdir -p "$state"
port=$((21000 + RANDOM % 20000))
cleanup() { [ -n "${srv:-}" ] && kill "$srv" 2> /dev/null; kill "$(cat "$state/pid" 2> /dev/null)" 2> /dev/null; rm -rf "$tmp"; }
trap cleanup EXIT
swtpm socket --tpm2 --tpmstate dir="$state" --server type=tcp,port="$port" \
  --ctrl type=tcp,port=$((port + 1)) --flags not-need-init,startup-clear --daemon --pid file="$state/pid"
sleep 1
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$port"
export TACTIQ_ANCHOR_DIR="$tmp/data" TACTIQ_ANCHOR_PEERS="$tmp/peers" TACTIQ_ANCHOR_RUN="$tmp/run"
export TACTIQ_KEYS_DIR="$tmp/keys" TACTIQ_AK_HANDLE=0x81010100
mkdir -p "$tmp/data" "$tmp/run" "$tmp/keys"; chmod 755 "$tmp/run"
printf 'TACTIQ-SWTPM-01\n' > "$tmp/keys/device_id"
printf '%s witness\n' "$(id -u daemon)" > "$tmp/peers"
sock="$tmp/run/anchor.sock"

fl() { tpm2_flushcontext -t > /dev/null; tpm2_flushcontext -s > /dev/null; }
tpm2_createek -c "$tmp/ek.ctx" -G ecc -u "$tmp/ek.pub" > /dev/null; fl
tpm2_createak -C "$tmp/ek.ctx" -c "$tmp/ak.ctx" -G ecc -g sha256 -s ecdsa -u "$here/period-ak.pub" -n "$tmp/ak.name" > /dev/null; fl
tpm2_evictcontrol -C o -c "$tmp/ak.ctx" 0x81010100 > /dev/null; fl
"$bin" define > /dev/null

python3 -I - "$here" > "$tmp/heads" <<'EOF'
import hashlib, sys
prev, out = "0" * 64, []
for seq in range(1, 9):
    line = '{"seq":%d,"prev":"%s","boot_id":"b-1","type":"state_change","n":%d}' % (seq, prev, seq)
    prev = hashlib.sha256(line.encode()).hexdigest()
    out.append(line)
    print(seq, prev)
open(f"{sys.argv[1]}/period-witness.jsonl", "w").write("\n".join(out) + "\n")
EOF
head_of() { awk -v s="$1" '$1==s {print $2}' "$tmp/heads"; }
CTX=$(printf cartridge-manifest | sha256sum | cut -d' ' -f1)

PY='import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode()+b"\n")
print(s.makefile().readline().strip())'
anchor() {
  "$bin" serve 2> "$tmp/serve.log" & srv=$!
  for _ in $(seq 50); do [ -S "$sock" ] && break; sleep 0.1; done
  for seq in "$@"; do
    r=$(sudo -n -u daemon python3 -I -c "$PY" "$sock" "head $CTX $seq $(head_of "$seq")")
    [ "$r" = sealed ] || { echo "not sealed: witness $seq: $r"; cat "$tmp/serve.log"; exit 1; }
  done
  kill "$srv"; wait "$srv" 2> /dev/null || true; srv=; rm -f "$sock"
}

anchor 2 3
# An extend around the service: the index's write authorization is empty.
printf 'not through the service' | openssl dgst -sha256 -binary > "$tmp/foreign"
tpm2_nvextend 0x150001a -C 0x150001a -i "$tmp/foreign"
anchor 5
grep -q '^note break ' "$tmp/data/ledger" || { echo "the service wrote no break"; exit 1; }
"$bin" receipt "$N1" "$here/period-closed.tqar" > /dev/null
cp "$tmp/data/ledger" "$here/period-closed.tqar.ledger"

# Decision 14: close the period. The receipt above and its ledger are its
# record. The ledger moves out of the service's directory; nothing else is
# touched (what stays there is the lock file alone).
mv "$tmp/data/ledger" "$tmp/closed.ledger"
left=$(cd "$tmp/data" && find . -mindepth 1 | sort | tr '\n' ' ')
[ "$left" = "./lock " ] || { echo "the service left more than its lock: $left"; exit 1; }
tpm2_nvundefine 0x150001a -C o
"$bin" define > /dev/null
anchor 7
"$bin" receipt "$N2" "$here/period-new.tqar" > /dev/null
cp "$tmp/data/ledger" "$here/period-new.tqar.ledger"

ls -l "$here"/period-* | awk '{print $5, $NF}'
