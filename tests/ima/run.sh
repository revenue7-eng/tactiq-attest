#!/usr/bin/env bash
# PCR 10 and the IMA list in the agent's envelope, on a software TPM:
# tactiq-agent attest quoting PCR 0-10, then tactiq-envelope-verify check
# --ima-log against a list longer than the quoted one, as a list copied after
# the quote is.
#
#   bash tests/ima/run.sh      # exit 0 when every case holds
#
# Needs swtpm, tpm2-tools, python3 and the built binaries:
#   cargo build -p prover
#   cargo build --manifest-path tools/envelope-verify/Cargo.toml
# swtpm has no kernel, so the list is written here and PCR 10 is extended by
# hand with exactly what the kernel extends for each entry (SHA-256 of the
# template data). Nothing on the host TPM is touched.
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
mkdir -p "$tmp/work" "$tmp/out"
dev=TEST-IMA

fail=0
ok()  { echo "ok    $1"; }
bad() { echo "FAIL  $1"; fail=1; }
accept() { local l=$1 w=$2; shift 2; if "$verify" check "$@" > "$tmp/v.out" 2>&1 && grep -q '^VERDICT     ACCEPT' "$tmp/v.out" && grep -q -- "$w" "$tmp/v.out"; then ok "$l"; else bad "$l"; cat "$tmp/v.out"; fi; }
refuse() { local l=$1 w=$2; shift 2; if "$verify" check "$@" > "$tmp/v.out" 2>&1; then bad "$l: accepted"; cat "$tmp/v.out"; elif grep -q -- "$w" "$tmp/v.out"; then ok "$l"; else bad "$l: refused for another reason"; cat "$tmp/v.out"; fi; }

"$agent" provision "$dev" > /dev/null || { echo "provision failed"; exit 2; }

# The reference: PCR 0-9 of this swtpm. PCR 10 is not in it.
tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9 -o "$tmp/pcrs.bin" > /dev/null || exit 2
python3 -I - "$tmp/pcrs.bin" > "$tmp/ref.json" <<'EOF'
import json, sys
b = open(sys.argv[1], 'rb').read()
print(json.dumps({"format": "tactiq-pcr-reference/2", "bank": "sha256",
                  "pcr": {str(i): b[32 * i:32 * i + 32].hex() for i in range(10)}}))
EOF

# Five ima-ng entries, in both digest forms, and the extend value of each.
python3 -I - "$tmp" <<'EOF'
import hashlib, struct, sys
d = sys.argv[1]
paths = ["boot_aggregate", "/usr/lib/systemd/systemd", "/opt/tactiq/bin/tactiq-agent",
         "/opt/tactiq/bin/tactiq-stop", "/usr/bin/agentgateway"]
def entry(i, p, form, edit=False):
    f1 = b"sha256:\0" + hashlib.sha256(p.encode() + (b"x" if edit else b"")).digest()
    f2 = p.encode() + b"\0"
    data = b"".join(struct.pack("<I", len(f)) + f for f in (f1, f2))
    dig = hashlib.sha1(data).digest() if form == 1 else hashlib.sha256(data).digest()
    return struct.pack("<I", 10) + dig + struct.pack("<I", 6) + b"ima-ng" + struct.pack("<I", len(data)) + data, hashlib.sha256(data).hexdigest()
for form, name in ((1, "list-sha1.bin"), (256, "list-sha256.bin")):
    out = [entry(i, p, form) for i, p in enumerate(paths)]
    open(f"{d}/{name}", "wb").write(b"".join(e for e, _ in out))
    if form == 1:
        open(f"{d}/extend.txt", "w").write("\n".join(x for _, x in out) + "\n")
# entry 2 replaced by another file, digests recomputed so the list parses
out = [entry(i, p, 1, edit=(i == 1)) for i, p in enumerate(paths)]
open(f"{d}/list-edited.bin", "wb").write(b"".join(e for e, _ in out))
# the first two entries only: shorter than what the quote covers
out = [entry(i, p, 1) for i, p in enumerate(paths[:2])]
open(f"{d}/list-short.bin", "wb").write(b"".join(e for e, _ in out))
EOF

# The kernel measured three of the five before the quote.
for x in $(head -n 3 "$tmp/extend.txt"); do tpm2_pcrextend "10:sha256=$x" || exit 2; done

n=$(tpm2_getrandom --hex 32)
TACTIQ_PCR_SPEC=sha256:0,1,2,3,4,5,6,7,8,9,10 "$agent" attest --nonce "$n" > /dev/null || { echo "attest failed"; exit 1; }
s="$tmp/out/$(cd "$tmp/out" && ls *.bundle | sed 's/\.bundle$//')"
base=(--ak "$tmp/keys/ak.pub" --device "$dev" --pcr-ref "$tmp/ref.json" --nonce "$n")

echo "== a list copied after the quote"
accept "SHA-1 form: quote covers 3 of 5"   "through entry 3 of 5; 2 later" "$s" "${base[@]}" --ima-log "$tmp/list-sha1.bin"
accept "SHA-256 form: the same"            "through entry 3 of 5; 2 later" "$s" "${base[@]}" --ima-log "$tmp/list-sha256.bin"
grep -q 'ima last    /opt/tactiq/bin/tactiq-agent' "$tmp/v.out" && ok "names the last quoted entry" || { bad "last quoted entry not named"; cat "$tmp/v.out"; }

echo "== a list that is not the quoted one"
refuse "an entry replaced, digests fixed"  "no prefix of the list" "$s" "${base[@]}" --ima-log "$tmp/list-edited.bin"
refuse "shorter than the quoted part"      "no prefix of the list" "$s" "${base[@]}" --ima-log "$tmp/list-short.bin"
python3 -I - "$tmp/list-sha1.bin" "$tmp/list-bytes.bin" <<'EOF'
import sys
b = bytearray(open(sys.argv[1], 'rb').read()); b[-3] ^= 1
open(sys.argv[2], 'wb').write(b)
EOF
refuse "a byte edited, digest not fixed"  "not a binary IMA list" "$s" "${base[@]}" --ima-log "$tmp/list-bytes.bin"

echo "== PCR 10 is required on both sides"
TACTIQ_PCR_SPEC=sha256:0,1,2,3,4,5,6,7,8,9 "$agent" attest --nonce "$n" > /dev/null || exit 1
s9="$tmp/out/$(cd "$tmp/out" && ls -t *.bundle | head -n 1 | sed 's/\.bundle$//')"
refuse "envelope quoting 0-9 with --ima-log" "REJECT"            "$s9" "${base[@]}" --ima-log "$tmp/list-sha1.bin"
accept "the same envelope without it"        "PCR 0, 1, 2"       "$s9" "${base[@]}"
python3 -I - "$tmp/ref.json" "$tmp/ref10.json" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1])); r["pcr"]["10"] = "00" * 32
json.dump(r, open(sys.argv[2], "w"))
EOF
refuse "a reference that lists PCR 10"   "comes from the list" "$s" --ak "$tmp/keys/ak.pub" --device "$dev" --pcr-ref "$tmp/ref10.json" --nonce "$n" --ima-log "$tmp/list-sha1.bin"

[ $fail -eq 0 ] && echo "ALL HOLD" || echo "SOME FAILED"
exit $fail
