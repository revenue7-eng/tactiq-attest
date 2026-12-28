#!/usr/bin/env bash
# PCR 10-12 and the IMA list in the agent's envelope, on a software TPM:
# tactiq-agent attest quoting PCR 0-12, then tactiq-envelope-verify check
# --ima-log against a list longer than the quoted one, as a list copied after
# the quote is. The list mixes PCR 10 (executables) with 11 and 12, where the
# TactiQ OS policy measures data reads (vault, cartridges, agent state).
#
#   bash tests/ima/run.sh      # exit 0 when every case holds
#
# Needs swtpm, tpm2-tools, python3 and the built binaries:
#   cargo build -p prover
#   cargo build --manifest-path tools/envelope-verify/Cargo.toml
# swtpm has no kernel, so the list is written here and each PCR is extended by
# hand with exactly what the kernel extends for each entry (SHA-256 of the
# template data). Nothing on the host TPM is touched.
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
agent="$here/target/debug/tactiq-agent"
verify="$here/tools/envelope-verify/target/debug/tactiq-envelope-verify"
[ -x "$agent" ] || { echo "build first: cargo build -p prover"; exit 2; }
[ -x "$verify" ] || { echo "build first: cargo build --manifest-path tools/envelope-verify/Cargo.toml"; exit 2; }

tmp=$(mktemp -d); state="$tmp/swtpm"; mkdir -p "$state"
trap 'kill "$(cat "$state/pid" 2>/dev/null)" 2>/dev/null; rm -rf "$tmp"' EXIT
. "$here/tests/lib/swtpm.sh" || exit 2
swtpm_start "$state" || exit 2
export TACTIQ_KEYS_DIR="$tmp/keys" TACTIQ_WORK_DIR="$tmp/work" TACTIQ_OUT_DIR="$tmp/out"
mkdir -p "$tmp/work" "$tmp/out"
dev=TEST-IMA

fail=0
ok()  { echo "ok    $1"; }
bad() { echo "FAIL  $1"; fail=1; }
accept() { local l=$1 w=$2; shift 2; if "$verify" check "$@" > "$tmp/v.out" 2>&1 && grep -q '^VERDICT     ACCEPT' "$tmp/v.out" && grep -q -F -- "$w" "$tmp/v.out"; then ok "$l"; else bad "$l"; cat "$tmp/v.out"; fi; }
refuse() { local l=$1 w=$2; shift 2; if "$verify" check "$@" > "$tmp/v.out" 2>&1; then bad "$l: accepted"; cat "$tmp/v.out"; elif grep -q -F -- "$w" "$tmp/v.out"; then ok "$l"; else bad "$l: refused for another reason"; cat "$tmp/v.out"; fi; }
newest() { echo "$tmp/out/$(cd "$tmp/out" && ls *.bundle | sort | tail -n 1 | sed 's/\.bundle$//')"; }

"$agent" provision "$dev" > /dev/null || { echo "provision failed"; exit 2; }

# The reference: PCR 0-9 of this swtpm. PCR 10-12 are not in it.
tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9 -o "$tmp/pcrs.bin" > /dev/null || exit 2
python3 -I - "$tmp/pcrs.bin" > "$tmp/ref.json" <<'PY'
import json, sys
b = open(sys.argv[1], 'rb').read()
print(json.dumps({"format": "tactiq-pcr-reference/2", "bank": "sha256",
                  "pcr": {str(i): b[32 * i:32 * i + 32].hex() for i in range(10)}}))
PY

# Seven ima-ng entries in the order a boot of the board appends them, in both
# digest forms, and the PCR and extend value of each.
python3 -I - "$tmp" <<'PY'
import hashlib, struct, sys
d = sys.argv[1]
ents = [(10, "boot_aggregate"), (10, "/usr/lib/systemd/systemd"),
        (11, "/data/tactiq/vault/site.key"), (10, "/opt/tactiq/bin/tactiq-agent"),
        (12, "/data/tactiq/counter/epoch"), (10, "/opt/tactiq/bin/tactiq-stop"),
        (11, "/data/tactiq/cartridges/model.bin")]
def entry(pcr, p, form, edit=False):
    f1 = b"sha256:\0" + hashlib.sha256(p.encode() + (b"x" if edit else b"")).digest()
    f2 = p.encode() + b"\0"
    data = b"".join(struct.pack("<I", len(f)) + f for f in (f1, f2))
    dig = hashlib.sha1(data).digest() if form == 1 else hashlib.sha256(data).digest()
    e = struct.pack("<I", pcr) + dig + struct.pack("<I", 6) + b"ima-ng" + struct.pack("<I", len(data)) + data
    return e, f"{pcr}:sha256={hashlib.sha256(data).hexdigest()}"
def write(name, out):
    open(f"{d}/{name}", "wb").write(b"".join(e for e, _ in out))
for form, name in ((1, "list-sha1.bin"), (256, "list-sha256.bin")):
    out = [entry(pcr, p, form) for pcr, p in ents]
    write(name, out)
    if form == 1:
        open(f"{d}/extend.txt", "w").write("\n".join(x for _, x in out) + "\n")
# the vault read (PCR 11) replaced by another file, digests recomputed so the list parses
write("list-edited.bin", [entry(pcr, p, 1, edit=(i == 2)) for i, (pcr, p) in enumerate(ents)])
# the first three entries only: shorter than what the quote covers
write("list-short.bin", [entry(pcr, p, 1) for pcr, p in ents[:3]])
# the entries of a PCR the envelope leaves out, struck from the list as well
write("list-only10.bin", [entry(pcr, p, 1) for pcr, p in ents if pcr == 10])
write("list-no10.bin", [entry(pcr, p, 1) for pcr, p in ents if pcr != 10])
# one byte of the last path flipped, digest left as it was
b = bytearray(open(f"{d}/list-sha1.bin", "rb").read()); b[-3] ^= 1
open(f"{d}/list-bytes.bin", "wb").write(b)
PY

# The kernel measured five of the seven before the quote, each into its PCR.
for x in $(head -n 5 "$tmp/extend.txt"); do tpm2_pcrextend "$x" || exit 2; done

n=$(tpm2_getrandom --hex 32)
# The agent reads the list from TACTIQ_IMA_LOG (on the device, the copy a
# privileged timer refreshes) and keeps it beside the envelope.
TACTIQ_IMA_LOG="$tmp/list-sha1.bin" TACTIQ_PCR_SPEC=sha256:0,1,2,3,4,5,6,7,8,9,10,11,12 "$agent" attest --nonce "$n" > /dev/null || { echo "attest failed"; exit 1; }
s=$(newest)
base=(--ak "$tmp/keys/ak.pub" --device "$dev" --pcr-ref "$tmp/ref.json" --nonce "$n")

echo "== a list copied after the quote"
accept "SHA-1 form: PCR 10-12, 5 of 7" "PCR 10, 11, 12 are the list replayed through entry 5 of 7 (3 for PCR 10, 1 for PCR 11, 1 for PCR 12); 2 later" "$s" "${base[@]}" --ima-log "$tmp/list-sha1.bin"
accept "SHA-256 form: the same"        "through entry 5 of 7" "$s" "${base[@]}" --ima-log "$tmp/list-sha256.bin"
grep -q -F 'ima last    /data/tactiq/counter/epoch (PCR 12)' "$tmp/v.out" && ok "names the last quoted entry" || { bad "last quoted entry not named"; cat "$tmp/v.out"; }
kept=$(ls "$tmp/out"/ima-r*.bin 2>/dev/null)
[ -n "$kept" ] && cmp -s "$kept" "$tmp/list-sha1.bin" && ok "the agent kept the list as $(basename "$kept")" || bad "no list beside the envelope: $(ls "$tmp/out")"
accept "checked against the agent's copy"   "through entry 5 of 7" "$s" "${base[@]}" --ima-log "$kept"

echo "== a list that is not the quoted one"
refuse "a PCR 11 read replaced, digests fixed" "no prefix of the list"  "$s" "${base[@]}" --ima-log "$tmp/list-edited.bin"
refuse "shorter than the quoted part"          "no prefix of the list"  "$s" "${base[@]}" --ima-log "$tmp/list-short.bin"
refuse "a byte edited, digest not fixed"       "not a binary IMA list"  "$s" "${base[@]}" --ima-log "$tmp/list-bytes.bin"

echo "== the quoted set decides which PCRs the list must explain"
TACTIQ_PCR_SPEC=sha256:0,1,2,3,4,5,6,7,8,9,10 "$agent" attest --nonce "$n" > /dev/null || exit 1
s10=$(newest)
refuse "envelope quoting 0-10, list with 11 and 12" "does not quote PCR 11, 12" "$s10" "${base[@]}" --ima-log "$tmp/list-sha1.bin"
# The list is the device's too: the same envelope with those entries struck out.
accept "the same, entries struck from the list"     "no --log-pcrs given" "$s10" "${base[@]}" --ima-log "$tmp/list-only10.bin"
refuse "the same, against the PCRs of the build"    "does not quote PCR 11, 12" "$s10" "${base[@]}" --ima-log "$tmp/list-only10.bin" --log-pcrs 10,11,12
TACTIQ_PCR_SPEC=sha256:0,1,2,3,4,5,6,7,8,9,11,12 "$agent" attest --nonce "$n" > /dev/null || exit 1
sno10=$(newest)
refuse "envelope leaving out PCR 10"                "does not quote PCR 10;" "$sno10" "${base[@]}" --ima-log "$tmp/list-sha1.bin"
refuse "the same, entries struck from the list"     "does not quote PCR 10;" "$sno10" "${base[@]}" --ima-log "$tmp/list-no10.bin"
accept "every PCR of the build quoted"              "through entry 5 of 7" "$s" "${base[@]}" --ima-log "$tmp/list-sha1.bin" --log-pcrs 10,11,12
refuse "--log-pcrs without a list"                  "needs --ima-log" "$s" "${base[@]}" --log-pcrs 10,11,12
TACTIQ_PCR_SPEC=sha256:0,1,2,3,4,5,6,7,8,9 "$agent" attest --nonce "$n" > /dev/null || exit 1
s9=$(newest)
refuse "envelope quoting 0-9 with --ima-log" "quotes no PCR beyond"  "$s9" "${base[@]}" --ima-log "$tmp/list-sha1.bin"
accept "the same envelope without it"        "what ran after the boot"           "$s9" "${base[@]}"
python3 -I - "$tmp/ref.json" "$tmp/ref11.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); r["pcr"]["11"] = "00" * 32
json.dump(r, open(sys.argv[2], "w"))
PY
refuse "a reference that fixes PCR 11"   "comes from the list" "$s" --ak "$tmp/keys/ak.pub" --device "$dev" --pcr-ref "$tmp/ref11.json" --nonce "$n" --ima-log "$tmp/list-sha1.bin"

[ $fail -eq 0 ] && echo "ALL HOLD" || echo "SOME FAILED"
exit $fail
