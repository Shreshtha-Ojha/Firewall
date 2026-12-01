#!/usr/bin/env bash
# SYN-flood demo (milestone 6, step 3).
#
# A TCP server listens on the host (10.0.0.1:9000). From netns "test",
# hping3 floods it with SYNs from spoofed source addresses while a
# "legitimate" client (10.0.0.2) keeps opening connections. Three scenarios:
#
#   no-fw      flood from 1 spoofed source, firewall unloaded
#   fw         same flood, firewall loaded with default limits
#   fw-multi   flood from N spoofed sources at once, firewall loaded
#              (per-source limits multiply by N: shows where they stop)
#
# Spoofed sources are unused addresses in 10.0.0.0/24, so nothing leaves
# this machine (no backscatter onto a real network). Each gets a permanent
# fake ARP entry for the run: the host's SYN-ACKs then really go out on
# veth0 and are discarded on the far side (wrong MAC), like SYN-ACKs sent to
# a remote spoofed host, and the half-open connections never complete.
# Without these entries, ARP for the fake address fails after ~3 s and the
# kernel deletes the half-open connections whose SYN-ACKs were waiting for
# it (ICMP host-unreachable -> tcp_req_err), which a real flood doesn't get.
#
# Usage: sudo demo/syn_flood.sh [--duration S] [--sources N] [--backlog N]
#                               [--no-syncookies]
#   --no-syncookies  turn net.ipv4.tcp_syncookies off for the run (restored
#                    on exit). With cookies on, Linux survives a full SYN
#                    queue by itself; with them off you see what the
#                    firewall alone buys you.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
FW=./fw IF=veth0 NS=test
SRV_IP=10.0.0.1 PORT=9000
DUR=8 SOURCES=8 BACKLOG=1024 NOCOOKIES=0

while (($#)); do
    case $1 in
        --duration) DUR=$2; shift ;;
        --sources) SOURCES=$2; shift ;;
        --backlog) BACKLOG=$2; shift ;;
        --no-syncookies) NOCOOKIES=1 ;;
        *) echo "usage: sudo $0 [--duration S] [--sources N] [--backlog N] [--no-syncookies]" >&2
           exit 2 ;;
    esac
    shift
done

die() { echo "error: $*" >&2; exit 2; }
[[ $EUID -eq 0 ]] || die "run as root: sudo $0"
((DUR >= 4)) || die "--duration must be >= 4"
((SOURCES >= 1 && SOURCES <= 100)) || die "--sources must be 1..100"
for t in hping3 python3 timeout ss nstat ip; do
    command -v "$t" >/dev/null || die "missing tool: $t"
done
[[ -x $FW ]] || die "./fw not built; run 'make' first"
ip netns pids "$NS" >/dev/null 2>&1 || die "netns '$NS' missing; run: sudo ./setup_net.sh"
[[ -z $(ss -Hltn "sport = :$PORT") ]] || die "port $PORT already in use on the host"

TMP=$(mktemp -d)
PIDS=()
OLD_COOKIES=$(sysctl -n net.ipv4.tcp_syncookies)
OLD_NOMETRICS=$(sysctl -n net.ipv4.tcp_no_metrics_save)
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    wait 2>/dev/null
    sysctl -qw net.ipv4.tcp_syncookies="$OLD_COOKIES"
    sysctl -qw net.ipv4.tcp_no_metrics_save="$OLD_NOMETRICS"
    for ((i = 0; i < SOURCES; i++)); do
        ip neigh del "10.0.0.$((100 + i))" dev "$IF" 2>/dev/null
    done
    "$FW" unload "$IF" >/dev/null 2>&1
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
((NOCOOKIES)) && sysctl -qw net.ipv4.tcp_syncookies=0
# With syncookies off, once the SYN queue is 3/4 full Linux drops SYNs only
# from peers it hasn't seen complete a connection before ("unproven": no
# cached TCP metrics). If metrics were saved, the legit client would become
# "proven" after its first success and be waved through for the rest of the
# run. Don't save them: model a first-time visitor (restored on exit).
sysctl -qw net.ipv4.tcp_no_metrics_save=1
for ((i = 0; i < SOURCES; i++)); do
    ip neigh replace "10.0.0.$((100 + i))" lladdr "02:00:00:00:00:$(printf %02x $((100 + i)))" \
        dev "$IF" nud permanent || die "ip neigh replace failed"
done

NSX=(ip netns exec "$NS")
HZ=$(getconf CLK_TCK)

# softirq jiffies summed over all CPUs (7th field of the "cpu" line).
softirq() { awk '$1 == "cpu" { print $8 }' /proc/stat; }
kstat()   { nstat -saz "$1" | awk -v k="$1" '$1 == k { print $2 }'; }
fwstat()  { "$FW" stats 2>/dev/null | awk -v k="$1" '$1 == k { print $2 }'; }

# run_scenario NAME FW(0|1) NSOURCES
run_scenario() {
    local name=$1 usefw=$2 nsrc=$3 i
    "$FW" unload "$IF" >/dev/null 2>&1
    if ((usefw)); then
        "$FW" load "$IF" >"$TMP/load.out" 2>&1 || { cat "$TMP/load.out"; die "fw load failed"; }
    fi
    ip tcp_metrics flush all >/dev/null 2>&1 || true   # forget "proven" peers

    # A fresh listener per scenario: closing the old one frees its SYN queue,
    # so leftovers from the previous flood can't leak into this one.
    python3 demo/tcp_server.py "$SRV_IP" "$PORT" "$BACKLOG" & local srv=$!
    PIDS+=("$srv")
    sleep 0.5
    # Half-open connections of the PREVIOUS listener aren't freed when it
    # closes: each one is dropped when its SYN-ACK retransmit timer next fires
    # (~1 s). Wait for them to go, or they inflate this scenario's peak.
    for ((i = 0; i < 50; i++)); do
        [[ -z $(ss -Hnt state syn-recv "sport = :$PORT") ]] && break
        sleep 0.2
    done

    local fw_tcp0=0 fw_rl0=0 fw_ho0=0
    if ((usefw)); then
        fw_tcp0=$(fwstat tcp) fw_rl0=$(fwstat syn_limited) fw_ho0=$(fwstat halfopen_limited)
    fi
    local ck0 qf0 si0 t0
    ck0=$(kstat TcpExtSyncookiesSent) qf0=$(kstat TcpExtListenDrops)
    si0=$(softirq) t0=$(date +%s.%N)

    # Peak number of half-open (SYN_RECV) connections on the listener.
    # Sampled every 0.1 s; every 10th sample also goes into the timeline.
    ( while :; do ss -Hnt state syn-recv "sport = :$PORT" | wc -l; sleep 0.1; done ) \
        >"$TMP/synrecv" & local smp=$!
    PIDS+=("$smp")

    # The attackers: SIGINT at the end makes hping3 print its statistics.
    for ((i = 0; i < nsrc; i++)); do
        timeout -s INT "$DUR" "${NSX[@]}" hping3 -S --flood -a "10.0.0.$((100 + i))" \
            -p "$PORT" "$SRV_IP" >"$TMP/hp$i" 2>&1 &
        PIDS+=($!)
    done

    sleep 1                                 # let the queue fill first
    local legit
    legit=$("${NSX[@]}" python3 demo/legit_client.py "$SRV_IP" "$PORT" \
            "$((DUR - 2))" 0.2 3)
    wait "${PIDS[@]: -nsrc}" 2>/dev/null    # attackers stop at DUR

    local t1 si1
    si1=$(softirq) t1=$(date +%s.%N)
    kill "$smp" "$srv" 2>/dev/null; wait "$smp" "$srv" 2>/dev/null

    local sent=0 n
    for ((i = 0; i < nsrc; i++)); do
        n=$(grep -oE '^[0-9]+ packets transmitted' "$TMP/hp$i" | cut -d' ' -f1)
        sent=$((sent + ${n:-0}))
    done
    local seen=- rl=- ho=-
    if ((usefw)); then
        seen=$(($(fwstat tcp) - fw_tcp0))
        rl=$(($(fwstat syn_limited) - fw_rl0))
        ho=$(($(fwstat halfopen_limited) - fw_ho0))
    fi
    local peak ck qf cpu
    peak=$(sort -n "$TMP/synrecv" | tail -1)
    ck=$(($(kstat TcpExtSyncookiesSent) - ck0))
    qf=$(($(kstat TcpExtListenDrops) - qf0))
    TIMELINES+=("$(printf '%-9s' "$name") $(awk 'NR % 10 == 1 { printf "%s ", $1 }' "$TMP/synrecv")")
    cpu=$(awk -v a="$si0" -v b="$si1" -v t0="$t0" -v t1="$t1" -v hz="$HZ" \
          'BEGIN { printf "%.0f", (b - a) / hz / (t1 - t0) * 100 }')

    # legit = "attempts=N ok=N failed=N median_ms=X p95_ms=X"
    local -A L
    local kv
    for kv in $legit; do L[${kv%%=*}]=${kv#*=}; done
    printf '%-9s %3d %10d %10s %9s %9s %8d %8d %8d %6s/%-4s %8s %8s %5s%%\n' \
        "$name" "$nsrc" "$sent" "$seen" "$rl" "$ho" "${peak:-0}" "$ck" "$qf" \
        "${L[ok]:-?}" "${L[attempts]:-?}" "${L[median_ms]:-?}" "${L[p95_ms]:-?}" "$cpu"
}

echo "SYN-flood demo  $(date '+%F %T')  kernel $(uname -r)"
echo "duration ${DUR}s, listen backlog $BACKLOG, syncookies $(sysctl -n net.ipv4.tcp_syncookies)," \
     "tcp_max_syn_backlog $(sysctl -n net.ipv4.tcp_max_syn_backlog), XDP mode: generic (veth)"
echo
printf '%-9s %3s %10s %10s %9s %9s %8s %8s %8s %11s %8s %8s %6s\n' \
    scenario src sent fw_seen syn_lim ho_lim synrecv cookies kdrops \
    "legit ok" med_ms p95_ms softirq
TIMELINES=()
run_scenario no-fw    0 1
run_scenario fw       1 1
run_scenario fw-multi 1 "$SOURCES"
echo
echo "half-open connections on the listener, once per second (flood starts at 0):"
printf '  %s\n' "${TIMELINES[@]}"
cat <<'EOF'

columns: src = spoofed attacker addresses; sent = SYNs hping3 sent;
fw_seen = TCP packets the XDP program saw; syn_lim / ho_lim = SYNs dropped by
the per-source rate limit / half-open cap; synrecv = peak half-open
connections on the listener; cookies = SYN cookies the kernel sent;
kdrops = SYNs the kernel's listener dropped (TcpExtListenDrops: queue full,
or 3/4 full and the peer is unknown, with syncookies off);
legit ok = successful connects by 10.0.0.2 (one every 0.2 s, 3 s timeout);
med_ms / p95_ms = their connect time; softirq = softirq CPU, % of one CPU
(packet processing, including XDP in generic mode).
EOF
