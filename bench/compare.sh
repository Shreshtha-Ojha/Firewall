#!/usr/bin/env bash
# Benchmark (milestone 9): the same traffic against no firewall, iptables,
# nftables and this project's XDP firewall, measured.
#
# Every run puts a "real user" (10.0.0.2, netns "test") on the server
# (10.0.0.1, host) while an attacker in the same netns does one of:
#
#   clean       nothing (the firewall's cost when there is no attack)
#   udp-flood   UDP flood from a blocklisted source (10.0.0.200) at a UDP
#               service on port 9001
#   udp-drop    same flood, but WITHOUT the user's download, so softirq CPU
#               time is almost only attack packets: gives CPU cost per packet
#   udp-drop-1k same as udp-drop, with 1000 blocklist entries (the attacker is
#               the last one): how does the cost grow with the rule set?
#   syn-flood   SYN flood from 1 spoofed source at the TCP service on port
#               9000; Linux SYN cookies OFF (the attack can fill the queue)
#   syn-cookies same, SYN cookies ON (the Linux default)
#   syn-flood-8 SYN flood from 8 spoofed sources, SYN cookies ON
#
# The real user meanwhile:
#   - opens a TCP connection to :9000 every 0.2 s (3 s timeout): success
#     rate and connect time
#   - downloads with iperf3 from :5201 (a different service on the same
#     host): throughput (not in udp-drop, udp-drop-1k)
#
# Modes (what protects the host), all enforcing the same policy on veth0:
# blocklist; at most 100 SYN/s (burst 200) per source; at most 256 half-open
# connections per source; TCP that belongs to no connection is dropped.
#   none      nothing loaded
#   iptables  blocklist + hashlimit in raw/PREROUTING (before conntrack, the
#             cheapest place iptables has), connlimit + conntrack in INPUT.
#             Set IPTABLES=iptables-legacy to use the old backend.
#   nft       the same hooks in one nftables table; the blocklist is a set
#   xdp       this project's firewall with its default limits
# One difference can't be removed: connlimit / "ct count" count ALL of a
# source's connections, this firewall only the half-open ones.
#
# Each (scenario, mode) is run --reps times; bench/report.py prints the
# medians. Raw results (one JSON object per run) go to --out.
#
# For the run only (restored on exit, also on Ctrl-C):
#   net.ipv4.tcp_syncookies       set per scenario
#   net.ipv4.tcp_no_metrics_save=1  the user stays a first-time visitor
#   permanent fake ARP entries for the spoofed sources (see milestone 6)
#
# Usage: sudo bench/compare.sh [--duration S] [--reps N] [--modes LIST]
#                              [--scenarios LIST] [--out FILE]
#   LIST is comma-separated, e.g. --modes none,nft,xdp --scenarios clean,syn-flood
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
FW=./fw IF=veth0 NS=test
SRV=10.0.0.1 TCP_PORT=9000 UDP_PORT=9001 IPERF_PORT=5201 BACKLOG=1024
BLOCKED=10.0.0.200            # the blocklisted source (udp-flood)
SPOOF_BASE=100 MAX_SOURCES=8  # SYN-flood sources: 10.0.0.100 .. 10.0.0.107
DUR=10 REPS=3
MODES=none,iptables,nft,xdp
SCENARIOS=clean,udp-flood,udp-drop,udp-drop-1k,syn-flood,syn-cookies,syn-flood-8
OUT=
IPT=${IPTABLES:-iptables}
BLOCKLIST_1K=1000            # fits the XDP firewall's src_rules map (1024)

usage() { echo "usage: sudo $0 [--duration S] [--reps N] [--modes LIST] [--scenarios LIST] [--out FILE]" >&2; exit 2; }
while (($#)); do
    case $1 in
        --duration) DUR=${2-}; shift ;;
        --reps) REPS=${2-}; shift ;;
        --modes) MODES=${2-}; shift ;;
        --scenarios) SCENARIOS=${2-}; shift ;;
        --out) OUT=${2-}; shift ;;
        *) usage ;;
    esac
    shift
done

die() { echo "error: $*" >&2; exit 2; }
[[ $EUID -eq 0 ]] || die "run as root: sudo $0"
[[ $DUR =~ ^[0-9]+$ ]] && ((DUR >= 5)) || die "--duration must be a number >= 5"
[[ $REPS =~ ^[0-9]+$ ]] && ((REPS >= 1)) || die "--reps must be a number >= 1"
IFS=, read -ra MODE_LIST <<<"$MODES"
IFS=, read -ra SCEN_LIST <<<"$SCENARIOS"
for m in "${MODE_LIST[@]}"; do
    [[ $m =~ ^(none|iptables|nft|xdp)$ ]] || die "unknown mode '$m' (none, iptables, nft, xdp)"
    case $m in
        iptables) need=("$IPT" "$IPT-restore" conntrack) ;;
        nft)      need=(nft conntrack) ;;
        *)        need=() ;;
    esac
    for t in "${need[@]}"; do
        command -v "$t" >/dev/null ||
            die "mode $m needs $t (sudo apt update; sudo apt install iptables nftables conntrack)"
    done
done
for s in "${SCEN_LIST[@]}"; do
    [[ $s =~ ^(clean|udp-flood|udp-drop|udp-drop-1k|syn-flood|syn-cookies|syn-flood-8)$ ]] || die "unknown scenario '$s'"
done
for t in hping3 python3 iperf3 ss ip nstat sysctl timeout; do
    command -v "$t" >/dev/null || die "missing tool: $t (sudo apt install ${t/nstat/iproute2})"
done
[[ ,$MODES, != *,xdp,* || -x $FW ]] || die "./fw not built; run 'make' first"
ip netns pids "$NS" >/dev/null 2>&1 || die "netns '$NS' missing; run: sudo ./setup_net.sh"
for p in $TCP_PORT $IPERF_PORT; do
    [[ -z $(ss -Hltn "sport = :$p") ]] || die "TCP port $p already in use on the host"
done
[[ -z $(ss -Hlun "sport = :$UDP_PORT") ]] || die "UDP port $UDP_PORT already in use on the host"
ip link show "$IF" | grep -q xdp && die "an XDP program is already attached to $IF; run: sudo ./fw unload $IF"

mkdir -p bench/out
[[ -n $OUT ]] || OUT=bench/out/compare-$(date +%Y%m%d-%H%M%S).jsonl
: >"$OUT" || die "cannot write $OUT"

NSX=(ip netns exec "$NS")
HZ=$(getconf CLK_TCK)
TMP=$(mktemp -d)
PIDS=()
OLD_COOKIES=$(sysctl -n net.ipv4.tcp_syncookies)
OLD_NOMETRICS=$(sysctl -n net.ipv4.tcp_no_metrics_save)
FAKE_SRCS=("$BLOCKED")
for ((i = 0; i < MAX_SOURCES; i++)); do FAKE_SRCS+=("10.0.0.$((SPOOF_BASE + i))"); done

cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    wait 2>/dev/null
    for m in "${MODE_LIST[@]}"; do mode_down "$m"; done
    sysctl -qw net.ipv4.tcp_syncookies="$OLD_COOKIES"
    sysctl -qw net.ipv4.tcp_no_metrics_save="$OLD_NOMETRICS"
    for a in "${FAKE_SRCS[@]}"; do ip neigh del "$a" dev "$IF" 2>/dev/null; done
    rm -rf "$TMP"
}
# iptables (nft backend) leaves its tables behind, empty but still hooked into
# the packet path, which would make later "none" runs not quite "none".
# Remember which tables existed, so that drop_empty_tables removes only new ones.
TABLES_BEFORE=$(nft list tables 2>/dev/null) && KNOW_TABLES=1 || KNOW_TABLES=0
if nft list ruleset 2>/dev/null | grep 'hook' >/dev/null; then
    echo "note: this machine already has netfilter rules; every mode, also 'none', pays for them" >&2
fi
drop_empty_tables() {
    local t
    ((KNOW_TABLES)) || return 0
    for t in raw filter; do
        grep -qx "table ip $t" <<<"$TABLES_BEFORE" && continue
        "$IPT" -t "$t" -S | grep -E '^-(A|N)' >/dev/null && continue   # someone uses it now
        nft delete table ip "$t"
    done
}
trap cleanup EXIT
trap 'exit 130' INT TERM

sysctl -qw net.ipv4.tcp_no_metrics_save=1
for a in "${FAKE_SRCS[@]}"; do
    last=${a##*.}
    ip neigh replace "$a" lladdr "02:00:00:00:00:$(printf %02x "$last")" dev "$IF" nud permanent ||
        die "ip neigh replace $a failed"
done

# ---------------------------------------------------------------------------
# Modes: the same policy, enforced by different mechanisms
# ---------------------------------------------------------------------------
# blocklist SCENARIO : the blocked sources, one per line. The attacker comes
# last: the worst case for a rule list that is walked in order.
blocklist() {
    local i
    if [[ $1 == udp-drop-1k ]]; then
        for ((i = 0; i < BLOCKLIST_1K - 1; i++)); do echo "10.99.$((i / 250)).$((i % 250 + 1))"; done
    fi
    echo "$BLOCKED"
}

# Own chains, reached by one jump each, so existing rules stay untouched.
iptables_up() {
    {
        echo '*raw'
        echo ':XFWB_RAW - [0:0]'
        blocklist "$1" | sed 's|.*|-A XFWB_RAW -s &/32 -j DROP|'
        echo '-A XFWB_RAW -p tcp --syn -m hashlimit --hashlimit-name xfwb --hashlimit-mode srcip --hashlimit-above 100/sec --hashlimit-burst 200 -j DROP'
        echo "-I PREROUTING -i $IF -j XFWB_RAW"
        echo 'COMMIT'
        echo '*filter'
        echo ':XFWB_IN - [0:0]'
        echo '-A XFWB_IN -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN'
        echo '-A XFWB_IN -p tcp -m conntrack --ctstate INVALID -j DROP'
        echo '-A XFWB_IN -p tcp ! --syn -m conntrack --ctstate NEW -j DROP'
        echo '-A XFWB_IN -p tcp --syn -m connlimit --connlimit-above 256 --connlimit-mask 32 --connlimit-saddr -j DROP'
        echo "-I INPUT -i $IF -j XFWB_IN"
        echo 'COMMIT'
    } | "$IPT-restore" --noflush
}

nft_up() {
    nft -f - <<EOF
table ip xfw_bench {
    set blocked { type ipv4_addr; elements = { $(blocklist "$1" | paste -sd,) } }
    set synrate { type ipv4_addr; size 65536; flags dynamic,timeout; timeout 60s; }
    set conns   { type ipv4_addr; size 65536; flags dynamic; }
    chain pre {
        type filter hook prerouting priority raw; policy accept;
        iifname != "$IF" accept
        ip saddr @blocked counter drop
        tcp flags & (fin|syn|rst|ack) == syn update @synrate { ip saddr limit rate over 100/second burst 200 packets } counter drop
    }
    chain in {
        type filter hook input priority filter; policy accept;
        iifname != "$IF" accept
        ct state established,related accept
        meta l4proto tcp ct state invalid counter drop
        tcp flags & (fin|syn|rst|ack) != syn ct state new counter drop
        tcp flags & (fin|syn|rst|ack) == syn add @conns { ip saddr ct count over 256 } counter drop
    }
}
EOF
}

# mode_up MODE SCENARIO
mode_up() {
    local a
    case $1 in
        none) ;;
        iptables) iptables_up "$2" || die "loading the iptables rules failed" ;;
        nft)      nft_up "$2" || die "loading the nftables rules failed" ;;
        xdp)
            "$FW" load "$IF" >"$TMP/load.out" 2>&1 || { cat "$TMP/load.out" >&2; die "fw load failed"; }
            for a in $(blocklist "$2"); do
                "$FW" add src "$a/32" drop >/dev/null || die "fw add src $a failed"
            done
            ;;
    esac
}
mode_down() {   # mode_down MODE : remove its state; safe when nothing is loaded
    case $1 in
        iptables)
            "$IPT" -t raw -D PREROUTING -i "$IF" -j XFWB_RAW
            "$IPT" -t raw -F XFWB_RAW; "$IPT" -t raw -X XFWB_RAW
            "$IPT" -D INPUT -i "$IF" -j XFWB_IN
            "$IPT" -F XFWB_IN; "$IPT" -X XFWB_IN
            drop_empty_tables ;;
        nft) nft delete table ip xfw_bench ;;
        xdp) "$FW" unload "$IF" ;;
    esac >/dev/null 2>&1
    # Connections to the server that netfilter still remembers would let the
    # next run's SYNs with the same ports skip the "new connection" rules.
    case $1 in iptables|nft) conntrack -D -d "$SRV" >/dev/null 2>&1 ;; esac
    return 0
}

# ---------------------------------------------------------------------------
# Measurements
# ---------------------------------------------------------------------------
# Seconds since boot. Not `date`: WSL2 steps the wall clock (by more than a
# second, every half minute on our machine), which corrupts short intervals.
now() { cut -d' ' -f1 /proc/uptime; }
# /proc/stat "cpu" line: user nice system idle iowait irq softirq ...
cpu_jiffies() { awk '$1 == "cpu" { print $8, $2 + $3 + $4 + $7 + $8 }' /proc/stat; }
nst() { nstat -saz "$1" | awk -v k="$1" '$1 == k { print $2 }'; }
# Packets dropped by the active firewall, for whatever reason.
fw_dropped() {
    case $MODE in
        none) echo 0 ;;
        iptables)
            { "$IPT" -t raw -nvxL XFWB_RAW; "$IPT" -nvxL XFWB_IN; } |
                awk '$3 == "DROP" { s += $1 } END { printf "%.0f\n", s }' ;;
        nft)
            nft list table ip xfw_bench | grep -oE 'counter packets [0-9]+' |
                awk '{ s += $3 } END { printf "%.0f\n", s }' ;;
        xdp)    # every drop path bumps exactly one of these
            "$FW" stats | awk '$1 ~ /^(dropped|malformed|ct_invalid|ipv6_dropped|syn_limited|halfopen_limited)$/ \
                { s += $2 } END { printf "%.0f\n", s }' ;;
    esac
}

start_services() {
    python3 demo/tcp_server.py "$SRV" "$TCP_PORT" "$BACKLOG" & PIDS+=($!)
    python3 bench/udp_sink.py "$SRV" "$UDP_PORT" & PIDS+=($!)
    iperf3 -s -1 -B "$SRV" -p "$IPERF_PORT" >/dev/null 2>&1 & PIDS+=($!)
    local i
    for ((i = 0; i < 50; i++)); do
        [[ -n $(ss -Hltn "sport = :$TCP_PORT") && -n $(ss -Hltn "sport = :$IPERF_PORT") ]] && break
        sleep 0.1
    done
    # Half-open connections of the previous run's listener outlive it by
    # about a second; wait for them to go so they don't count in this run.
    for ((i = 0; i < 50; i++)); do
        [[ -z $(ss -Hnt state syn-recv "sport = :$TCP_PORT") ]] && break
        sleep 0.2
    done
}
stop_all() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    wait "${PIDS[@]}" 2>/dev/null
    PIDS=()
}

# attackers SCENARIO : start the attack in the background, for DUR seconds.
# SIGINT at the end makes hping3 print how many packets it sent.
attackers() {
    local n=0 i
    case $1 in
        clean) return ;;
        udp-*)
            timeout -s INT "$DUR" "${NSX[@]}" hping3 --udp --flood -a "$BLOCKED" \
                -p "$UDP_PORT" -d 64 "$SRV" >"$TMP/hp0" 2>&1 & PIDS+=($!)
            return ;;
        syn-flood|syn-cookies) n=1 ;;
        syn-flood-8) n=$MAX_SOURCES ;;
    esac
    for ((i = 0; i < n; i++)); do
        timeout -s INT "$DUR" "${NSX[@]}" hping3 -S --flood -a "10.0.0.$((SPOOF_BASE + i))" \
            -p "$TCP_PORT" "$SRV" >"$TMP/hp$i" 2>&1 & PIDS+=($!)
    done
}

# run_one SCENARIO MODE REP : one measured run, appends a JSON line to OUT
run_one() {
    local scen=$1 rep=$3
    MODE=$2
    rm -f "$TMP"/hp* "$TMP"/iperf.json "$TMP"/legit "$TMP"/synrecv
    case $scen in syn-flood) sysctl -qw net.ipv4.tcp_syncookies=0 ;;
                  *)         sysctl -qw net.ipv4.tcp_syncookies=1 ;; esac
    ip tcp_metrics flush all >/dev/null 2>&1 || true
    mode_up "$MODE" "$scen"
    start_services

    local in0 out0 dr0 cpu0 t0
    in0=$(nst IpInReceives) out0=$(nst IpOutRequests) dr0=$(fw_dropped)
    cpu0=$(cpu_jiffies) t0=$(now)

    ( while :; do ss -Hnt state syn-recv "sport = :$TCP_PORT" | wc -l; sleep 0.2; done ) \
        >"$TMP/synrecv" & local smp=$!
    attackers "$scen"
    local attack_pids=("${PIDS[@]:3}")

    sleep 1   # let the attack take hold before the user arrives
    local ip= download=1
    case $scen in udp-drop|udp-drop-1k) download=0 ;; esac
    if ((download)); then   # timeout: iperf3 can hang if its connection dies in the flood
        timeout $((DUR + 8)) "${NSX[@]}" iperf3 -c "$SRV" -p "$IPERF_PORT" -R -t $((DUR - 2)) -J \
            >"$TMP/iperf.json" 2>/dev/null &
        ip=$!
    fi
    "${NSX[@]}" python3 demo/legit_client.py "$SRV" "$TCP_PORT" $((DUR - 2)) 0.2 3 >"$TMP/legit"
    [[ -n $ip ]] && wait "$ip" 2>/dev/null
    ((${#attack_pids[@]})) && wait "${attack_pids[@]}" 2>/dev/null

    local in1 out1 dr1 cpu1 t1
    in1=$(nst IpInReceives) out1=$(nst IpOutRequests) dr1=$(fw_dropped)
    cpu1=$(cpu_jiffies) t1=$(now)
    kill "$smp" 2>/dev/null; wait "$smp" 2>/dev/null
    stop_all
    mode_down "$MODE"

    local sent=0 n f
    for f in "$TMP"/hp*; do
        [[ -e $f ]] || continue
        n=$(grep -oE '^[0-9]+ packets transmitted' "$f" | cut -d' ' -f1)
        sent=$((sent + ${n:-0}))
    done
    local -A L=()
    local kv
    for kv in $(cat "$TMP/legit"); do L[${kv%%=*}]=${kv#*=}; done
    local bps peak
    bps=$(python3 -c '
import json, sys
try:
    print(int(json.load(open(sys.argv[1]))["end"]["sum_received"]["bits_per_second"]))
except Exception:
    print(0)' "$TMP/iperf.json")
    peak=$(sort -n "$TMP/synrecv" | tail -1)

    read -r si0 busy0 <<<"$cpu0"
    read -r si1 busy1 <<<"$cpu1"
    python3 - "$OUT" <<EOF
import json, math, sys
secs = $t1 - $t0
def num(s):
    try:
        v = float(s)
        return None if math.isnan(v) else v
    except ValueError:
        return None
rec = {
    "scenario": "$scen", "mode": "$MODE", "rep": $rep, "secs": round(secs, 3),
    "syncookies": $(sysctl -n net.ipv4.tcp_syncookies),
    "attack_sent": $sent,
    "ip_in": $in1 - $in0,
    "ip_out": $out1 - $out0,
    "fw_dropped": $dr1 - $dr0,
    "softirq_pct": round(($si1 - $si0) / $HZ / secs * 100, 1),
    "busy_pct": round(($busy1 - $busy0) / $HZ / secs * 100, 1),
    "legit_attempts": int("${L[attempts]:-0}"),
    "legit_ok": int("${L[ok]:-0}"),
    "legit_median_ms": num("${L[median_ms]:-nan}"),
    "legit_p95_ms": num("${L[p95_ms]:-nan}"),
    "download": bool($download),
    "iperf_bps": $bps if $download else None,
    "synrecv_peak": ${peak:-0},
}
with open(sys.argv[1], "a") as f:
    f.write(json.dumps(rec) + "\n")
print(f"  {rec['scenario']:<12} {rec['mode']:<8} rep {rec['rep']}: "
      f"user {rec['legit_ok']}/{rec['legit_attempts']} connects, "
      f"{'iperf %.2f Gbit/s, ' % (rec['iperf_bps'] / 1e9) if rec['download'] else ''}attack {rec['attack_sent'] / secs / 1e3:.0f} kpps, "
      f"reached IP stack {rec['ip_in']}, softirq {rec['softirq_pct']}%", flush=True)
EOF
}

echo "Benchmark $(date '+%F %T'), kernel $(uname -r), $(nproc) CPUs, XDP generic mode (veth)"
echo "duration ${DUR}s x $REPS reps; modes: $MODES; scenarios: $SCENARIOS"
[[ ,$MODES, == *,iptables,* ]] && echo "iptables: $("$IPT" --version)"
[[ ,$MODES, == *,nft,* ]] && echo "nftables: $(nft --version)"
echo "about $((REPS * ${#SCEN_LIST[@]} * ${#MODE_LIST[@]} * (DUR + 3) / 60 + 1)) minutes"
echo "raw results: $OUT"
# Interleave modes inside each rep, so slow drift (thermal, background load)
# affects every mode the same way.
for ((rep = 1; rep <= REPS; rep++)); do
    for scen in "${SCEN_LIST[@]}"; do
        for mode in "${MODE_LIST[@]}"; do run_one "$scen" "$mode" "$rep"; done
    done
done
echo
python3 bench/report.py "$OUT"
