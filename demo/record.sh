#!/usr/bin/env bash
# Everything needed to record or present the attack demo, in one command:
#
#   1. create the test network if it is missing, load the firewall
#   2. start the dashboard server and open the page in the browser
#   3. wait while you put the terminal and the browser side by side
#   4. run demo/attack_demo.sh, pausing for Enter before each phase
#   5. keep the dashboard up for questions, until you press Enter
#
# Whatever this script started is stopped at the end (also on Ctrl-C).
# What to say in each phase: docs/DEMO_SCRIPT.md
#
# Usage: sudo demo/record.sh [--auto] [--no-browser] [--phase-seconds N]
#   --auto              don't pause between phases
#   --no-browser        don't try to open the browser
#   --phase-seconds N   passed on to attack_demo.sh (default 15)
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
FW=./fw IF=veth0 NS=test DPORT=8080
URL=http://localhost:$DPORT/
BROWSER=1
DEMO_ARGS=(--step)

usage() { echo "usage: sudo $0 [--auto] [--no-browser] [--phase-seconds N]" >&2; exit 2; }
PHASE_ARGS=()
while (($#)); do
    case $1 in
        --auto) DEMO_ARGS=() ;;
        --no-browser) BROWSER=0 ;;
        --phase-seconds) [[ ${2-} =~ ^[0-9]+$ ]] || usage; PHASE_ARGS=(--phase-seconds "$2"); shift ;;
        *) usage ;;
    esac
    shift
done

die() { echo "error: $*" >&2; exit 2; }
[[ $EUID -eq 0 ]] || die "run as root: sudo $0"
[[ -x $FW ]] || die "./fw not built; run 'make' first"
command -v hping3 >/dev/null || die "missing tool: hping3 (sudo apt install hping3)"
[[ -z $(ss -Hltn "sport = :$DPORT") ]] || die "port $DPORT in use: is dashboard/server.py already running? Stop it first"

DASH_PID= LOADED=0
LOG=$(mktemp)
cleanup() {
    [[ -n $DASH_PID ]] && { kill "$DASH_PID" 2>/dev/null; wait "$DASH_PID" 2>/dev/null; }
    ((LOADED)) && "$FW" unload "$IF" >/dev/null 2>&1
    rm -f "$LOG"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if ! ip link show "$IF" >/dev/null 2>&1 || ! ip netns pids "$NS" >/dev/null 2>&1; then
    ./setup_net.sh >/dev/null || die "setup_net.sh failed"
fi
if ! ip link show "$IF" | grep xdp >/dev/null; then
    "$FW" load "$IF" >"$LOG" 2>&1 || { cat "$LOG" >&2; die "fw load $IF failed"; }
    LOADED=1
fi

# setsid: Ctrl-C in this terminal must not reach the server directly, so that
# it keeps serving while attack_demo.sh cleans up.
setsid python3 dashboard/server.py --port "$DPORT" >"$LOG" 2>&1 &
DASH_PID=$!
for ((i = 0; i < 50; i++)); do
    [[ -n $(ss -Hltn "sport = :$DPORT") ]] && break
    kill -0 "$DASH_PID" 2>/dev/null || { cat "$LOG" >&2; die "the dashboard server stopped"; }
    sleep 0.1
done

# Best effort, as the user who ran sudo: a browser should not run as root.
open_browser() {
    local win=/mnt/c/Windows/System32/cmd.exe as=()
    [[ -n ${SUDO_USER-} ]] && as=(sudo -u "$SUDO_USER")
    if [[ -x $win ]]; then   # WSL: the Windows default browser
        (cd /mnt/c && timeout 10 "${as[@]}" "$win" /c start "$URL") >/dev/null 2>&1
    elif command -v xdg-open >/dev/null; then
        timeout 10 "${as[@]}" xdg-open "$URL" >/dev/null 2>&1
    else
        return 1
    fi
}
((BROWSER)) && { open_browser || echo "(could not open the browser; open the address below yourself)"; }

cat <<TXT

Dashboard:  $URL
Layout:     terminal on the left half (Win+Left), browser on the right (Win+Right)
            terminal at least 85 columns wide; this one has $(tput cols 2>/dev/null || echo '?')
Talk track: docs/DEMO_SCRIPT.md

Start the screen recorder when both are visible.
TXT
read -rp "Press Enter to start the demo " </dev/tty
clear 2>/dev/null

demo/attack_demo.sh "${DEMO_ARGS[@]}" "${PHASE_ARGS[@]}"
rc=$?
((rc == 0)) || exit "$rc"

echo
read -rp "Dashboard still running at $URL; press Enter to stop it " </dev/tty
