#!/usr/bin/env bash
# Background traffic for watching the dashboard (milestone 7).
#
# From netns "test" towards the host (10.0.0.1), until Ctrl-C:
#   - ping, 5 per second                       -> icmp
#   - a TCP connection attempt to port 9000 every second
#                                              -> tcp, ct_new (RST if nothing listens)
#   - a UDP datagram to port 9999 every second -> udp
#   - every 20 s: a 4 s SYN flood from spoofed 10.0.0.100
#                                              -> syn_limited, halfopen_limited
#
# Unlike demo/syn_flood.sh this never loads, reloads or unloads the
# firewall, so the dashboard keeps one continuous history.
#
# Usage: sudo demo/traffic.sh [--no-flood]
set -uo pipefail

NS=test DST=10.0.0.1
FLOOD=1
case ${1-} in
    "") ;;
    --no-flood) FLOOD=0 ;;
    *) echo "usage: sudo $0 [--no-flood]" >&2; exit 2 ;;
esac
[[ $EUID -eq 0 ]] || { echo "run as root: sudo $0" >&2; exit 1; }
ip netns pids "$NS" >/dev/null 2>&1 || { echo "netns '$NS' missing; run: sudo ./setup_net.sh" >&2; exit 1; }
for t in hping3 nc ping; do
    command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 1; }
done
ip link show veth0 2>/dev/null | grep -q xdp ||
    echo "note: no XDP program on veth0; run 'sudo ./fw load veth0' to see counters move"

NSX=(ip netns exec "$NS")
PIDS=()
# Stop the loops AND what they're running right now (a flood would otherwise
# continue for up to 4 s). `timeout` passes the TERM on to hping3.
cleanup() {
    for p in "${PIDS[@]}"; do pkill -TERM -P "$p" 2>/dev/null; kill "$p" 2>/dev/null; done
    wait 2>/dev/null
    echo; echo "stopped"
}
trap cleanup EXIT
trap 'exit 0' INT TERM

"${NSX[@]}" ping -q -i 0.2 "$DST" >/dev/null 2>&1 & PIDS+=($!)

( while :; do
      "${NSX[@]}" nc -z -w 1 "$DST" 9000 >/dev/null 2>&1
      echo hi | "${NSX[@]}" nc -u -w 0 "$DST" 9999 >/dev/null 2>&1
      sleep 1
  done ) & PIDS+=($!)

if ((FLOOD)); then
    ( sleep 5
      while :; do
          "${NSX[@]}" timeout -s INT 4 hping3 -S --flood -a 10.0.0.100 -p 9000 "$DST" >/dev/null 2>&1
          sleep 16
      done ) & PIDS+=($!)
fi

MSG="ping, TCP + UDP once a second"
((FLOOD)) && MSG+=", a 4 s SYN flood every 20 s from 10.0.0.100 (first after 5 s)"
echo "traffic running ($MSG); Ctrl-C to stop"
wait
