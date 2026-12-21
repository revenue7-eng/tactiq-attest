# swtpm_start STATE_DIR: start swtpm on a TCP port pair (server, server + 1)
# and export TPM2TOOLS_TCTI for it; SWTPM_PORT is the server port.
#
# The port is drawn below the ephemeral range: outgoing connections take
# their local ports from that range, and swtpm cannot bind a port one of
# them holds (issue #67). A port still in use, server or control, is drawn
# again, up to 10 times; any other swtpm error is reported at once.
# SWTPM_FIRST_PORT sets the first draw (for tests/lib/swtpm-test.sh).
swtpm_start() {
  local state=$1 lo base top try port err
  read -r lo _ < /proc/sys/net/ipv4/ip_local_port_range 2> /dev/null || lo=32768
  base=10000
  top=$((lo - 2))
  [ "$top" -gt "$base" ] || base=1024
  for try in 1 2 3 4 5 6 7 8 9 10; do
    if [ "$try" = 1 ] && [ -n "${SWTPM_FIRST_PORT:-}" ]; then
      port=$SWTPM_FIRST_PORT
    else
      port=$((base + RANDOM % (top - base)))
    fi
    if err=$(swtpm socket --tpm2 --tpmstate dir="$state" --server type=tcp,port="$port" \
      --ctrl type=tcp,port=$((port + 1)) --flags not-need-init,startup-clear \
      --daemon --pid file="$state/pid" 2>&1); then
      sleep 1
      SWTPM_PORT=$port
      export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$port"
      return 0
    fi
    case $err in
      *"Address already in use"*) ;;
      *) echo "$err" >&2; return 1 ;;
    esac
  done
  echo "swtpm: no free port pair after 10 draws" >&2
  return 1
}
