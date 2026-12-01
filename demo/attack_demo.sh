#!/usr/bin/env bash
# Attack demo (milestone 8): a SYN flood against a server, in five captioned
# phases, while a real user keeps connecting. Watch it next to the dashboard
# (sudo dashboard/server.py, http://localhost:8080/).
#
#   1 baseline     no attack: the user's connects succeed
#   2 unprotected  SYN flood, firewall limits OFF: the user is locked out
#   3 protected    limits ON (defaults): flood dropped in XDP, user back
#   4 many-sources flood from 8 spoofed sources: per-source limits x8, locked out
#   5 syncookies   Linux SYN cookies on as the backstop: user back
#
# The firewall stays loaded the whole time (one continuous dashboard
# history); protections are switched with `fw set`. If the demo loaded it,
# it unloads it at the end; otherwise it restores the previous settings.
#
# For the demo only (all restored on exit, also on Ctrl-C):
#   net.ipv4.tcp_syncookies=0 until phase 5    (else Linux hides the attack)
#   net.ipv4.tcp_no_metrics_save=1             (the user stays a first-time visitor)
#   permanent fake ARP entries for the spoofed sources 10.0.0.100-107
#   (replies stay on this machine; see milestone 6, step 3)
#
# Usage: sudo demo/attack_demo.sh [--phase-seconds N] [--step]
#   --phase-seconds N   length of each phase (default 15)
#   --step              wait for Enter before each phase (for live talks)
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
FW=./fw IF=veth0 NS=test SRV=10.0.0.1 PORT=9000
PHASE_S=15 STEP=0 SOURCES=8

while (($#)); do
    case $1 in
        --phase-seconds) PHASE_S=${2-}; shift ;;
        --step) STEP=1 ;;
        *) echo "usage: sudo $0 [--phase-seconds N] [--step]" >&2; exit 2 ;;
    esac
    shift
done

die() { echo "error: $*" >&2; exit 2; }
[[ $EUID -eq 0 ]] || die "run as root: sudo $0"
[[ $PHASE_S =~ ^[0-9]+$ ]] && ((PHASE_S >= 5)) || die "--phase-seconds must be a number >= 5"
for t in hping3 python3 ss ip sysctl; do command -v "$t" >/dev/null || die "missing tool: $t"; done
[[ -x $FW ]] || die "./fw not built; run 'make' first"
ip netns pids "$NS" >/dev/null 2>&1 || die "netns '$NS' missing; run: sudo ./setup_net.sh"
[[ -z $(ss -Hltn "sport = :$PORT") ]] || die "port $PORT already in use on the host"

if [[ -t 1 ]]; then B=$'\e[1m' D=$'\e[2m' N=$'\e[0m'; else B= D= N=; fi
NSX=(ip netns exec "$NS")
TMP=$(mktemp -d)
PHASE_FILE=$TMP/phase
PIDS=() FLOOD_PIDS=() SRV_PID=

# ---------------------------------------------------------------------------
# Save state, set up, and always restore
# ---------------------------------------------------------------------------
OLD_COOKIES=$(sysctl -n net.ipv4.tcp_syncookies)
OLD_NOMETRICS=$(sysctl -n net.ipv4.tcp_no_metrics_save)
LOADED_BY_US=0
SAVED_SETTINGS=()
if ip link show "$IF" | grep -q xdp; then
    # Remember syn-rate / halfopen-max exactly ("default", "off" or a number).
    mapfile -t SAVED_SETTINGS < <("$FW" list --json | python3 -c '
import json, sys
for s in json.load(sys.stdin)["settings"]:
    if s["name"] in ("syn-rate", "halfopen-max"):
        print(s["name"], "default" if s["default"] else s["value"])')
    ((${#SAVED_SETTINGS[@]} == 2)) || die "could not read current settings (fw list --json)"
else
    "$FW" load "$IF" >/dev/null || die "fw load $IF failed"
    LOADED_BY_US=1
fi

cleanup() {
    for p in "${FLOOD_PIDS[@]}" "${PIDS[@]}" $SRV_PID; do kill "$p" 2>/dev/null; done
    wait 2>/dev/null
    sysctl -qw net.ipv4.tcp_syncookies="$OLD_COOKIES"
    sysctl -qw net.ipv4.tcp_no_metrics_save="$OLD_NOMETRICS"
    for ((i = 0; i < SOURCES; i++)); do ip neigh del "10.0.0.$((100 + i))" dev "$IF" 2>/dev/null; done
    if ((LOADED_BY_US)); then
        "$FW" unload "$IF" >/dev/null 2>&1
    else
        for line in "${SAVED_SETTINGS[@]}"; do "$FW" set $line >/dev/null 2>&1; done
    fi
    rm -rf "$TMP"
    echo; echo "${D}demo stopped; sysctls, ARP entries and firewall state restored${N}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

sysctl -qw net.ipv4.tcp_syncookies=0 net.ipv4.tcp_no_metrics_save=1
ip tcp_metrics flush all >/dev/null 2>&1 || true
for ((i = 0; i < SOURCES; i++)); do
    ip neigh replace "10.0.0.$((100 + i))" lladdr "02:00:00:00:00:$(printf %02x $((100 + i)))" \
        dev "$IF" nud permanent || die "ip neigh replace failed"
done

start_server() {
    [[ -n $SRV_PID ]] && { kill "$SRV_PID" 2>/dev/null; wait "$SRV_PID" 2>/dev/null; }
    python3 demo/tcp_server.py "$SRV" "$PORT" 1024 & SRV_PID=$!
    for ((i = 0; i < 25; i++)); do   # wait until it listens
        [[ -n $(ss -Hltn "sport = :$PORT") ]] && return; sleep 0.1
    done
    die "server did not start"
}
flood_from() {   # flood_from SRC : one hping3 --flood in the background
    "${NSX[@]}" hping3 -S --flood -a "$1" -p "$PORT" "$SRV" >/dev/null 2>&1 &
    FLOOD_PIDS+=($!)
}
phase() {        # phase NUM NAME TITLE : banner, optional pause, label for the user line
    ((STEP)) && read -rp "${D}press Enter for phase $1${N}" </dev/tty
    echo
    echo "${B}== Phase $1/5: $3 ==${N}"
    echo "$2" >"$PHASE_FILE"
}
say() { echo "   $*"; }
run() { echo "   ${D}\$ $*${N}"; "$@" >/dev/null || die "$* failed"; }

start_server
"$FW" set syn-rate default >/dev/null && "$FW" set halfopen-max default >/dev/null
echo baseline >"$PHASE_FILE"
"${NSX[@]}" python3 demo/legit_live.py "$SRV" "$PORT" "$PHASE_FILE" & PIDS+=($!)

echo "${B}SYN-flood attack demo${N}  (${PHASE_S} s per phase; dashboard: sudo dashboard/server.py)"
say "server: 10.0.0.1:$PORT on the host; the real user: 10.0.0.2 (netns 'test'),"
say "connecting 5x per second (1 s timeout). One line per second shows how that goes."

# ---------------------------------------------------------------------------
phase 1 baseline "baseline, no attack"
say "Normal traffic only. Firewall loaded with its default limits."
say "Expect: OK, connects in well under a millisecond."
sleep "$PHASE_S"

# ---------------------------------------------------------------------------
phase 2 unprotected "SYN flood, firewall limits OFF"
run "$FW" set syn-rate off
run "$FW" set halfopen-max off
flood_from 10.0.0.100
say "hping3 sends SYNs as fast as it can (hundreds of thousands per second),"
say "from spoofed 10.0.0.100. Each one takes a slot in the server's SYN queue"
say "and is never completed."
say "Expect: the queue fills within milliseconds; the user's connects time out."
say "Dashboard: TCP rate jumps, drops stay ~0, ct_new explodes."
sleep "$PHASE_S"

# ---------------------------------------------------------------------------
phase 3 protected "same flood, firewall limits ON"
run "$FW" set syn-rate default
run "$FW" set halfopen-max default
start_server
say "Per source: at most 100 new SYNs/s (burst 200) and 256 half-open connections."
say "The listener was restarted: the half-open connections from phase 2 would"
say "otherwise occupy the queue for about a minute before timing out."
say "Expect: OK again, while the flood continues."
say "Dashboard: drops/s ~ flood rate, main reason SYN rate limit;"
say "10.0.0.100 at 256 / 256 'at cap'."
sleep "$PHASE_S"

# ---------------------------------------------------------------------------
phase 4 many-sources "flood from 8 spoofed sources"
for ((i = 1; i < SOURCES; i++)); do flood_from "10.0.0.$((100 + i))"; done
say "Seven more spoofed sources (10.0.0.101-107) join. Each gets its own"
say "allowance: 8 x 256 = 2048 half-open, more than the server can queue."
say "Expect: FAILING again. Per-source limits can't stop an attacker who"
say "controls many addresses; spoofing them is free."
say "Dashboard: 8 initiators at cap."
sleep "$PHASE_S"

# ---------------------------------------------------------------------------
phase 5 syncookies "backstop: Linux SYN cookies on"
echo "   ${D}\$ sysctl net.ipv4.tcp_syncookies=1${N}"
sysctl -qw net.ipv4.tcp_syncookies=1
say "When the queue is full, the kernel stops storing half-open connections"
say "and encodes them in the SYN-ACK's sequence number instead."
say "Expect: OK again. The firewall still drops ~99.9% of the flood in XDP;"
say "cookies handle what gets through. Layers, not alternatives."
sleep "$PHASE_S"

echo
echo "${B}== done ==${N}"
