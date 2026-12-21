#!/usr/bin/env bash
# swtpm_start (tests/lib/swtpm.sh) must start swtpm even when the port it
# draws, or the control port next to it, is in use: it draws again. The
# ports it draws are below the ephemeral range, where outgoing connections
# take their local ports. Needs swtpm, tpm2-tools.
set -u
cd "$(dirname "$0")/../.." || exit 2
. tests/lib/swtpm.sh || exit 2
tmp=$(mktemp -d)
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2> /dev/null; done
  for f in "$tmp"/*/pid; do [ -f "$f" ] && kill "$(cat "$f")" 2> /dev/null; done
  rm -rf "$tmp"
}
trap cleanup EXIT

fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

# an swtpm that holds a port, started with the plain command
mkdir -p "$tmp/hold"
for _ in $(seq 20); do
  held=$((10000 + RANDOM % 20000))
  swtpm socket --tpm2 --tpmstate dir="$tmp/hold" --server type=tcp,port="$held" \
    --ctrl type=tcp,port=$((held + 1)) --flags not-need-init,startup-clear \
    --daemon --pid file="$tmp/hold/pid" 2> /dev/null && break
done
[ -f "$tmp/hold/pid" ] || { echo "could not start the holding swtpm"; exit 2; }
read -r lo _ < /proc/sys/net/ipv4/ip_local_port_range

for first in "$held" "$((held - 1))"; do
  what="first draw $first (server or control port held)"
  mkdir -p "$tmp/s$first"
  if SWTPM_FIRST_PORT=$first swtpm_start "$tmp/s$first"; then
    [ "$SWTPM_PORT" != "$first" ] && ok "$what: drew again, port $SWTPM_PORT" || bad "$what: kept the held port"
    [ "$SWTPM_PORT" -lt "$((lo - 1))" ] && ok "port $SWTPM_PORT below the ephemeral range ($lo)" || bad "port $SWTPM_PORT not below $lo"
    tpm2_getrandom 8 > /dev/null 2>&1 && ok "the TPM answers on $TPM2TOOLS_TCTI" || bad "no answer on $TPM2TOOLS_TCTI"
  else
    bad "$what: swtpm_start failed"
  fi
done

# a failure that is not a busy port is reported, not retried
if swtpm_start "$tmp/missing-dir" 2> "$tmp/err"; then
  bad "a missing state directory started"
else
  ok "a missing state directory fails: $(head -n 1 "$tmp/err")"
fi

[ "$fail" = 0 ] && echo "swtpm-test: PASS" || { echo "swtpm-test: FAIL"; exit 1; }
