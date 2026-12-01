#!/usr/bin/env bash
# Automated end-to-end tests for the XDP firewall.
#
#   make                  # build first, as your normal user
#   sudo tests/run.sh     # recreates the test network, loads the firewall,
#                         # sends specific packets and checks the counters
#
# Each test does: snapshot `fw stats` -> send known packets -> snapshot again
# -> assert the counter DELTAS (e.g. "tcp +3, ct_invalid +3"). Every drop
# exit in xdp_fw.c bumps its own counter, so the deltas prove which path a
# packet took. On a failure, all counters that moved are printed, plus the
# output of the failing command, so you can see what happened instead.
#
# Counters that background traffic can move on their own (IPv6 neighbour
# discovery: non_ipv4, ipv6_dropped) are only checked with ">=".
#
# Exit code: 0 if every check passed, 1 otherwise. Takes about 30 seconds
# (the timeout test must wait out the 10 s CLOSED timeout).
#
# WARNING: recreates veth0/veth1 and the "test" netns, and unloads/reloads
# the firewall several times (rules are lost).
set -uo pipefail          # no -e: a failing check must not abort the run

cd "$(dirname "$0")/.."   # repo root, so ./fw and setup_net.sh resolve
FW=./fw
NSX=(ip netns exec test)  # run a command inside the netns
IF=veth0

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
if [[ -t 1 ]]; then G=$'\e[32m' R=$'\e[31m' Y=$'\e[33m' B=$'\e[1m' N=$'\e[0m'
else G= R= Y= B= N=; fi
PASSED=0 FAILED=0 SKIPPED=0
FAILED_NAMES=()
SECTION=""

section() { SECTION=$1; printf '\n%s%s%s\n' "$B" "$1" "$N"; }
pass()    { PASSED=$((PASSED + 1)); printf '  %sPASS%s  %s\n' "$G" "$N" "$1"; }
fail()    { FAILED=$((FAILED + 1)); FAILED_NAMES+=("$SECTION: $1")
            printf '  %sFAIL%s  %s\n' "$R" "$N" "$1"; }
skip()    { SKIPPED=$((SKIPPED + 1)); printf '  %sSKIP%s  %s\n' "$Y" "$N" "$1"; }
die()     { printf '%serror:%s %s\n' "$R" "$N" "$1" >&2; exit 2; }
indent()  { sed 's/^/        | /'; }

# check DESC CMD...   : pass if CMD exits 0. On failure, show its output.
check() {
    local desc=$1; shift
    if "$@" >"$TMP/cmd.out" 2>&1; then pass "$desc"
    else fail "$desc"; tail -n 15 "$TMP/cmd.out" | indent; fi
}

# check_exit DESC WANT CMD... : pass if CMD exits with status WANT.
check_exit() {
    local desc=$1 want=$2; shift 2
    "$@" >"$TMP/cmd.out" 2>&1
    local rc=$?
    if ((rc == want)); then pass "$desc (exit $rc)"
    else fail "$desc (exit $rc, want $want)"; tail -n 15 "$TMP/cmd.out" | indent; fi
}

# ---------------------------------------------------------------------------
# Counter deltas
# ---------------------------------------------------------------------------
begin()  { "$FW" stats >"$TMP/before" || die "fw stats failed"; }
finish() { "$FW" stats >"$TMP/after"  || die "fw stats failed"; DELTAS_SHOWN=0; }

val() { awk -v k="$1" '$1 == k { print $2; f = 1 } END { if (!f) print "NA" }' "$2"; }

show_deltas() {
    ((DELTAS_SHOWN)) && return
    DELTAS_SHOWN=1
    echo "        counters that moved in this step:"
    paste "$TMP/before" "$TMP/after" |
        awk '{ d = $4 - $2; if (d) printf "        | %-13s +%d\n", $1, d }'
}

# expect COUNTER OP N : OP is =, >= or <= ; compares (after - before) with N.
expect() {
    local name=$1 op=$2 want=$3 b a d ok
    b=$(val "$name" "$TMP/before"); a=$(val "$name" "$TMP/after")
    if [[ $b == NA || $a == NA ]]; then fail "counter '$name' not in fw stats"; return; fi
    d=$((a - b))
    case $op in
        "=")  ok=$((d == want)) ;;
        ">=") ok=$((d >= want)) ;;
        "<=") ok=$((d <= want)) ;;
        *)    die "bad op $op" ;;
    esac
    if ((ok)); then pass "$name +$d (want $op $want)"
    else fail "$name +$d (want $op $want)"; show_deltas; fi
}

# ---------------------------------------------------------------------------
# Background processes: always wrapped in `timeout`, so nothing can hang the
# run. timeout puts its command in its own process group and signals the
# whole group, so killing the timeout PID also kills `sh -c` pipelines.
# ---------------------------------------------------------------------------
PIDS=()
spawn() { "$@" </dev/null & PIDS+=($!); LAST_PID=$!; }

cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    wait 2>/dev/null
    "$FW" unload "$IF" >/dev/null 2>&1
    rm -rf "$TMP"
}

reload() {   # reload [--debug] : fresh maps, default settings
    "$FW" unload "$IF" >/dev/null 2>&1
    "$FW" load "$IF" "$@" >"$TMP/load.out" 2>&1 || {
        cat "$TMP/load.out" >&2; die "fw load $IF $* failed"; }
}

# hping3 from the netns. ALWAYS pass an explicit source-port base (-s BASE):
# hping3 picks a "random" base per run that can repeat between runs started
# close together, and a reused (src port -> dst port) 4-tuple hits an existing
# conntrack entry instead of creating a new one (ct_new would be off).
# Bases in use: 30000 (s5), 31000 (s8), 32000/32100 (s9), 33000 (s15),
# 40000 -k (s6, s13: same tuple on purpose), 41000-44000 (s17), 46000-50000 (s18),
# 51000 (s22), 52000 (s23: same tuples on purpose).
hp() { "${NSX[@]}" hping3 "$@" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------
[[ $EUID -eq 0 ]] || die "run as root: sudo $0"
for t in hping3 nc python3 timeout ip tc ss curl; do
    command -v "$t" >/dev/null || die "missing tool: $t"
done
# Host-side listener ports must be free. A leftover `nc -l 9000` from manual
# testing would accept the test's connection instead of the test's own
# listener: counters look right but the data check fails. (Ports inside the
# netns are always free: setup_net.sh creates a fresh netns.)
for p in 9000 9003 9004; do
    if [[ -n $(ss -Hltn "sport = :$p") ]]; then
        die "TCP port $p is already in use on the host (leftover 'nc -l'?):"$'\n'"$(ss -ltnp "sport = :$p")"$'\n'"stop it and rerun: sudo pkill -9 -f 'nc -l $p'  (-9: a job stopped with Ctrl-Z ignores plain kill until resumed; sudo: it may be root-owned)"
    fi
done
[[ -x $FW ]] || die "./fw not built; run 'make' (as your user) first"
for src in xdp_fw.c fw.c fw_common.h; do
    [[ $FW -nt $src ]] || die "./fw is older than $src; run 'make' (as your user) first"
done

TMP=$(mktemp -d)
trap cleanup EXIT

printf '%sXDP firewall tests%s  (%s)\n' "$B" "$N" "$(date '+%F %T')"

# ---------------------------------------------------------------------------
section "1. setup: network, load, attachment"
# ---------------------------------------------------------------------------
./setup_net.sh >"$TMP/setup.out" 2>&1 || { cat "$TMP/setup.out"; die "setup_net.sh failed"; }
grep -q warning "$TMP/setup.out" && HAVE_V6=0 || HAVE_V6=1
reload
HOST_MAC=$(cat /sys/class/net/$IF/address)

check "XDP program attached in generic mode" sh -c "ip link show $IF | grep -q xdpgeneric"
check "TC egress filter attached"             sh -c "tc filter show dev $IF egress | grep -q tc_egress"
for m in stats src_rules port_rules conntrack config syn_rate halfopen; do
    check "map pinned: $m" test -e /sys/fs/bpf/xdp_fw/$m
done
check "default: ipv6 drop"     sh -c "$FW list | grep -Eq '^  ipv6 +drop'"
check "default: pickup strict" sh -c "$FW list | grep -Eq '^  pickup +strict'"
check "default: syn-rate 100/s"  sh -c "$FW list | grep -Eq '^  syn-rate +100 SYN/s per source \(default\)'"
check "default: syn-burst 200"   sh -c "$FW list | grep -Eq '^  syn-burst +200 SYNs \(default\)'"
check "default: halfopen-max 256" sh -c "$FW list | grep -Eq '^  halfopen-max +256 half-open per source \(default\)'"

# ---------------------------------------------------------------------------
section "2. ICMP and ARP pass"
# ---------------------------------------------------------------------------
begin
check "ping 10.0.0.2 (needs ARP too)" ping -c2 -W1 -i0.2 10.0.0.2
finish
expect icmp = 2
expect dropped = 0

# ---------------------------------------------------------------------------
section "3. inbound TCP connection (netns -> host:9000)"
# ---------------------------------------------------------------------------
begin
spawn timeout 5 nc -l 9000 >"$TMP/in.txt"; L=$LAST_PID
sleep 0.3
"${NSX[@]}" timeout 4 sh -c 'echo hi | nc -N 10.0.0.1 9000' >/dev/null 2>&1
wait "$L" 2>/dev/null
finish
check "data arrived" grep -qx hi "$TMP/in.txt"
expect ct_new = 1
expect ct_invalid = 0
expect tcp ">=" 4
check "fw ct shows 10.0.0.2:* -> 10.0.0.1:9000" \
    sh -c "$FW ct | grep -Eq '10\.0\.0\.2:[0-9]+ +-> +10\.0\.0\.1:9000'"

# ---------------------------------------------------------------------------
section "4. outbound TCP connection (host -> netns:9001), tracked by TC egress"
# ---------------------------------------------------------------------------
begin
spawn "${NSX[@]}" timeout 5 nc -l 9001 >"$TMP/out.txt"; L=$LAST_PID
sleep 0.3
timeout 4 sh -c 'echo hi | nc -N 10.0.0.2 9001' >/dev/null 2>&1
wait "$L" 2>/dev/null
finish
check "data arrived" grep -qx hi "$TMP/out.txt"
expect ct_new = 1
expect ct_invalid = 0
check "fw ct shows 10.0.0.1:* -> 10.0.0.2:9001" \
    sh -c "$FW ct | grep -Eq '10\.0\.0\.1:[0-9]+ +-> +10\.0\.0\.2:9001'"

# ---------------------------------------------------------------------------
section "5. stray ACKs (ACK scan) are dropped"
# ---------------------------------------------------------------------------
begin
hp -A -c 3 -i u100000 -s 30000 -p 9000 10.0.0.1
finish
expect tcp = 3
expect ct_invalid = 3
expect ct_new = 0

# ---------------------------------------------------------------------------
section "6. bare SYN to a closed port creates an entry (host RST -> CLOSED)"
# ---------------------------------------------------------------------------
begin
hp -S -c 1 -s 40000 -k -p 9002 10.0.0.1
T_CLOSED=$SECONDS
finish
expect ct_new = 1
expect ct_invalid = 0
check "fw ct: 10.0.0.2:40000 -> 10.0.0.1:9002 CLOSED" \
    sh -c "$FW ct | grep -Eq '10\.0\.0\.2:40000 +-> +10\.0\.0\.1:9002 +CLOSED'"

# ---------------------------------------------------------------------------
section "7. source rules (LPM): drop, pass exception, exact-match delete"
# ---------------------------------------------------------------------------
check "add src 10.0.0.2 drop" "$FW" add src 10.0.0.2 drop
begin
check_exit "ping 10.0.0.2 fails" 1 ping -c2 -W1 -i0.2 10.0.0.2
finish
expect dropped = 2
expect icmp = 0          # source rules run before the protocol switch
check "del src 10.0.0.2" "$FW" del src 10.0.0.2

check "add src 10.0.0.0/24 drop" "$FW" add src 10.0.0.0/24 drop
check "add src 10.0.0.2/32 pass" "$FW" add src 10.0.0.2/32 pass
begin
check "ping 10.0.0.2 works (longest prefix /32 pass wins)" ping -c2 -W1 -i0.2 10.0.0.2
finish
expect dropped = 0
check "del src 10.0.0.0/24" "$FW" del src 10.0.0.0/24
check "/32 survives deleting the /24" sh -c "$FW list | grep -q '10.0.0.2/32 -> pass'"
check "/24 is gone" sh -c "! $FW list | grep -q '10.0.0.0/24'"
check "del src 10.0.0.2/32" "$FW" del src 10.0.0.2/32

# ---------------------------------------------------------------------------
section "8. TCP port rule"
# ---------------------------------------------------------------------------
check "add port tcp 9000 drop" "$FW" add port tcp 9000 drop
begin
hp -S -c 1 -s 31000 -p 9000 10.0.0.1
finish
expect tcp = 1
expect dropped = 1
expect ct_new = 0        # dropped packets must not create state
check "del port tcp 9000" "$FW" del port tcp 9000
check_exit "del it again: no such rule" 1 "$FW" del port tcp 9000

# ---------------------------------------------------------------------------
section "9. UDP port rule"
# ---------------------------------------------------------------------------
check "add port udp 9001 drop" "$FW" add port udp 9001 drop
begin
hp -2 -c 1 -s 32000 -p 9001 10.0.0.1
finish
expect udp = 1
expect dropped = 1
begin
hp -2 -c 1 -s 32100 -p 9002 10.0.0.1
finish
expect udp = 1
expect dropped = 0
check "del port udp 9001" "$FW" del port udp 9001

# ---------------------------------------------------------------------------
section "10. malformed packets and fragments (hand-crafted frames)"
# ---------------------------------------------------------------------------
for k in short_tcp bad_ihl; do
    begin
    check "send $k" "${NSX[@]}" python3 tests/craft.py veth1 "$k" "$HOST_MAC"
    finish
    expect malformed = 1
    expect tcp = 0
done
begin
check "send fragment" "${NSX[@]}" python3 tests/craft.py veth1 fragment "$HOST_MAC"
finish
expect fragment = 1
expect malformed = 0     # later fragments carry no TCP header to check

# ---------------------------------------------------------------------------
section "11. IPv6 policy"
# ---------------------------------------------------------------------------
if ((HAVE_V6)); then
    begin
    check_exit "ping -6 fd00::2 fails (default drop)" 1 ping -6 -c2 -W1 -i0.2 fd00::2
    finish
    expect ipv6_dropped ">=" 1
    check "set ipv6 pass" "$FW" set ipv6 pass
    check "ping -6 fd00::2 works" ping -6 -c2 -W2 -i0.2 fd00::2
    check "set ipv6 drop" "$FW" set ipv6 drop
    check_exit "ping -6 fails again" 1 ping -6 -c2 -W1 -i0.2 fd00::2
else
    skip "IPv6 disabled on this system (setup_net.sh warned)"
fi

# ---------------------------------------------------------------------------
section "12. CLI argument handling"
# ---------------------------------------------------------------------------
check_exit "del missing src rule"   1 "$FW" del src 10.9.9.9
check_exit "bad prefix length"      2 "$FW" add src 10.0.0.0/33 drop
check_exit "bad port"               2 "$FW" add port tcp 70000 drop
check_exit "bad protocol"           2 "$FW" add port icmp 1 drop
check_exit "bad setting value"      2 "$FW" set ipv6 maybe
check_exit "unknown setting"        2 "$FW" set foo pass
check_exit "unknown load option"    2 "$FW" load "$IF" --verbose
check "firewall still attached after the rejected load" \
    sh -c "ip link show $IF | grep -q xdpgeneric"

# ---------------------------------------------------------------------------
section "13. idle timeout: expired entry is removed lazily"
# ---------------------------------------------------------------------------
# The CLOSED entry from section 6 expires 10 s after its last packet.
wait_s=$((T_CLOSED + 11 - SECONDS))
((wait_s > 0)) && { echo "        (waiting ${wait_s}s for the CLOSED timeout)"; sleep "$wait_s"; }
check "fw ct marks it (expired)" \
    sh -c "$FW ct | grep -E '10\.0\.0\.2:40000 +-> +10\.0\.0\.1:9002' | grep -q expired"
begin
hp -A -c 1 -s 40000 -k -p 9002 10.0.0.1     # same 4-tuple, not a SYN
finish
expect ct_expired = 1
expect ct_invalid = 1
check "entry is gone" \
    sh -c "! $FW ct | grep -Eq '10\.0\.0\.2:40000 +-> +10\.0\.0\.1:9002'"

# ---------------------------------------------------------------------------
section "14. strict pickup: a reload breaks an open connection"
# ---------------------------------------------------------------------------
spawn timeout 8 nc -l 9003 >"$TMP/strict.txt"; L=$LAST_PID
sleep 0.3
spawn "${NSX[@]}" timeout 8 sh -c '(sleep 2; echo late) | nc -N 10.0.0.1 9003'; C=$LAST_PID
sleep 0.7                      # connection is ESTABLISHED, no data yet
reload                         # fresh, empty conntrack table
begin
sleep 3                        # "late" is sent at ~2 s, then retransmitted
finish
check "data did NOT arrive" test ! -s "$TMP/strict.txt"
expect ct_invalid ">=" 1
expect ct_adopted = 0
kill "$L" "$C" 2>/dev/null; wait "$L" "$C" 2>/dev/null

# ---------------------------------------------------------------------------
section "15. loose pickup: the same scenario survives a reload"
# ---------------------------------------------------------------------------
spawn timeout 8 nc -l 9004 >"$TMP/loose.txt"; L=$LAST_PID
sleep 0.3
spawn "${NSX[@]}" timeout 8 sh -c '(sleep 2; echo late) | nc -N 10.0.0.1 9004'; C=$LAST_PID
sleep 0.7
reload
check "set pickup loose" "$FW" set pickup loose
begin
wait "$L" 2>/dev/null          # listener exits when the client closes
finish
check "data arrived after the reload" grep -qx late "$TMP/loose.txt"
expect ct_adopted ">=" 1
expect ct_invalid = 0
kill "$C" 2>/dev/null; wait "$C" 2>/dev/null

begin
hp -A -c 1 -s 33000 -p 9000 10.0.0.1    # the price: an ACK scan now creates state
finish
expect ct_adopted = 1
expect ct_invalid = 0

# ---------------------------------------------------------------------------
section "16. debug flag: tracing code removed unless --debug"
# ---------------------------------------------------------------------------
if command -v bpftool >/dev/null; then
    # Expected number of trace calls = what the COMPILER emitted into the xdp
    # section, not the number of DBG() sites: clang may merge identical
    # tails (syn_limited and halfopen_limited both print the same four
    # fields and then drop, so they share ONE call with two possible format
    # strings). Helper 177 = 0xb1 = bpf_trace_vprintk.
    ntrace() { bpftool prog dump xlated name xdp_fw | grep -c trace_vprintk; }
    want=$(llvm-objdump -d --mcpu=v3 --section=xdp xdp_fw.o 2>/dev/null | grep -c 'call 0xb1')
    reload
    check "no --debug: 0 trace calls in the loaded program" test "$(ntrace)" -eq 0
    reload --debug
    if ((want > 0)); then
        check "--debug: all $want trace calls the compiler emitted are kept" test "$(ntrace)" -eq "$want"
    else
        check "--debug: trace calls present (llvm-objdump unavailable)" test "$(ntrace)" -ge 1
    fi
    reload
else
    skip "bpftool not in root's PATH"
fi

# ---------------------------------------------------------------------------
section "17. per-source SYN rate limit (GCRA token bucket)"
# ---------------------------------------------------------------------------
# Section 16 ended with a fresh load: empty syn_rate map, default settings.
check "set syn-rate 10"  "$FW" set syn-rate 10
check "set syn-burst 5"  "$FW" set syn-burst 5
begin
hp -S -c 20 -i u1000 -s 41000 -p 9002 10.0.0.1      # 20 SYNs in ~20 ms from 10.0.0.2
finish
# Burst of 5 allowed; at 10/s a 6th token may be earned if hping3 is slow.
expect ct_new ">=" 5
expect ct_new "<=" 6
expect syn_limited ">=" 14
expect syn_limited "<=" 15
expect ct_invalid = 0

begin
hp -S -c 1 -a 10.0.0.3 -s 42000 -p 9002 10.0.0.1    # another (spoofed) source
finish
expect ct_new = 1                          # its own, full bucket
expect syn_limited = 0

sleep 0.6                                  # 0.6 s at 10/s refills the 5-SYN burst
begin
hp -S -c 3 -i u1000 -s 43000 -p 9002 10.0.0.1
finish
expect ct_new = 3
expect syn_limited = 0

check "set syn-rate off" "$FW" set syn-rate off
begin
hp -S -c 20 -i u1000 -s 44000 -p 9002 10.0.0.1
finish
expect ct_new = 20
expect syn_limited = 0

check "list shows syn-rate off" sh -c "$FW list | grep -Eq '^  syn-rate +off'"
check_exit "syn-rate 0 rejected"     2 "$FW" set syn-rate 0
check_exit "syn-rate 2000000 rejected" 2 "$FW" set syn-rate 2000000
check_exit "syn-burst off rejected"  2 "$FW" set syn-burst off
check "set syn-rate default"  "$FW" set syn-rate default
check "set syn-burst default" "$FW" set syn-burst default

# ---------------------------------------------------------------------------
section "18. per-source half-open cap"
# ---------------------------------------------------------------------------
# Spoofed sources (10.0.0.4, .5, .6) don't exist: the host's RST/SYN-ACK to
# them waits for an ARP reply that never comes, so it never reaches TC
# egress and the entries stay SYN_SENT (half-open), as in a spoofed flood.
reload                                     # clean halfopen map, defaults
check "set halfopen-max 5" "$FW" set halfopen-max 5
begin
hp -S -c 10 -i u1000 -a 10.0.0.4 -s 46000 -p 9002 10.0.0.1
finish
expect ct_new = 5
expect halfopen_limited = 5
expect syn_limited = 0
check "fw ct: 5 SYN_SENT entries from 10.0.0.4" \
    sh -c "[ \$($FW ct | grep -cE '10\.0\.0\.4:[0-9]+ +-> .*SYN_SENT') -eq 5 ]"

begin
hp -S -c 1 -a 10.0.0.5 -s 47000 -p 9002 10.0.0.1   # another source: own cap
finish
expect ct_new = 1
expect halfopen_limited = 0

# Slots are given back when the connection stops being half-open.
check "set halfopen-max 1" "$FW" set halfopen-max 1
begin                                      # via RST: closed port, real source
hp -S -c 3 -i u100000 -s 48000 -p 9002 10.0.0.1
finish
expect ct_new = 3
expect halfopen_limited = 0

begin                                      # via ESTABLISHED: real handshakes
spawn timeout 6 nc -lk 9000 >"$TMP/ho.txt"; L=$LAST_PID
sleep 0.3
for i in 1 2 3; do
    "${NSX[@]}" timeout 3 sh -c "echo hi$i | nc -N 10.0.0.1 9000" >/dev/null 2>&1
done
kill "$L" 2>/dev/null; wait "$L" 2>/dev/null
finish
check "3 sequential connections with halfopen-max 1" \
    sh -c "[ \$(grep -c '^hi[123]\$' $TMP/ho.txt) -eq 3 ]"
expect ct_new = 3
expect halfopen_limited = 0

check "set halfopen-max off" "$FW" set halfopen-max off
begin
hp -S -c 10 -i u1000 -a 10.0.0.6 -s 49000 -p 9002 10.0.0.1
finish
expect ct_new = 10
expect halfopen_limited = 0
check_exit "halfopen-max 0 rejected" 2 "$FW" set halfopen-max 0
check "set halfopen-max default" "$FW" set halfopen-max default

# ---------------------------------------------------------------------------
section "19. fw stats --json"
# ---------------------------------------------------------------------------
# Same counters as the text output. Background traffic (ARP, IPv6 router
# solicitations) can move counters between two calls, so instead of
# equality: text before <= json <= text after, for every counter.
"$FW" stats >"$TMP/t1"; "$FW" stats --json >"$TMP/j" 2>&1; "$FW" stats >"$TMP/t2"
check "json: one line, parses, same counters, values between two text snapshots" \
    python3 -c '
import json, sys
def text(p):
    return {k: int(v) for k, v in (l.split() for l in open(p))}
lines = open(sys.argv[2]).read().splitlines()
assert len(lines) == 1, f"{len(lines)} lines"
j = json.loads(lines[0])
assert set(j) == {"mono_ns", "stats"}, sorted(j)
assert isinstance(j["mono_ns"], int) and j["mono_ns"] > 0
a, b, s = text(sys.argv[1]), text(sys.argv[3]), j["stats"]
assert list(s) == list(a), "names/order differ from text output"
for k in s:
    assert a[k] <= s[k] <= b[k], f"{k}: {a[k]} <= {s[k]} <= {b[k]} fails"
' "$TMP/t1" "$TMP/j" "$TMP/t2"
check "json: mono_ns increases between calls" sh -c "
    a=\$($FW stats --json | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"mono_ns\"])')
    b=\$($FW stats --json | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"mono_ns\"])')
    [ \"\$b\" -gt \"\$a\" ]"
check_exit "stats with unknown option rejected" 2 "$FW" stats --xml

# ---------------------------------------------------------------------------
section "20. dashboard server"
# ---------------------------------------------------------------------------
DPORT=18080
if [[ -n $(ss -Hltn "sport = :$DPORT") ]]; then
    skip "port $DPORT in use; dashboard tests skipped"
else
    spawn timeout 20 python3 -B dashboard/server.py --port $DPORT --interval 0.2
    for ((i = 0; i < 25; i++)); do        # wait up to 5 s for the listener
        [[ -n $(ss -Hltn "sport = :$DPORT") ]] && break; sleep 0.2
    done
    URL=http://127.0.0.1:$DPORT
    check "listens on 127.0.0.1 only" \
        sh -c "ss -Hltn 'sport = :$DPORT' | awk '{print \$4}' | grep -qx '127.0.0.1:$DPORT'"
    check "/api/stats: snapshot with seq, mono_ns and all counters" sh -c "
        curl -sf $URL/api/stats | python3 -c '
import json, sys
j = json.load(sys.stdin)
assert {\"seq\", \"mono_ns\", \"stats\"} <= set(j), j
assert \"syn_limited\" in j[\"stats\"] and \"tcp\" in j[\"stats\"]
assert {s[\"name\"] for s in j[\"config\"][\"settings\"]} >= {\"ipv6\", \"syn-rate\"}, j
assert j[\"conntrack\"][\"capacity\"] == 65536, j'"
    # /events never ends by itself; read for 1.5 s (curl exits 28 on timeout).
    curl -sN --max-time 1.5 $URL/events >"$TMP/sse" 2>/dev/null
    check "/events: >= 3 snapshots in 1.5 s, seq and mono_ns increasing" python3 -c '
import json, sys
ev = [json.loads(l[6:]) for l in open(sys.argv[1]) if l.startswith("data: ")]
assert len(ev) >= 3, f"{len(ev)} events"
for a, b in zip(ev, ev[1:]):
    assert b["seq"] > a["seq"] and b["mono_ns"] > a["mono_ns"], (a, b)
' "$TMP/sse"
    check "/ serves the page" sh -c "curl -sf $URL/ | grep -q EventSource"
    # The page has its own list of counters (names + meanings); a counter
    # added to fw but not to the page would silently be missing.
    curl -sf $URL/ >"$TMP/page.html"
    check "page lists every counter of fw stats" sh -c "
        for k in \$($FW stats | awk '{print \$1}'); do
            grep -q \"\\[\\\"\$k\\\",\" $TMP/page.html || { echo \"missing: \$k\"; exit 1; }
        done"
    check "unknown path is 404" sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' $URL/nope) = 404 ]"
    "$FW" unload "$IF" >/dev/null 2>&1
    sleep 0.5                              # > one poll interval
    check "firewall unloaded: snapshot reports the error" sh -c "
        curl -sf $URL/api/stats | python3 -c '
import json, sys
j = json.load(sys.stdin)
assert \"stats\" not in j and j[\"error\"].startswith(\"cannot open\"), j'"
    reload
    kill "$LAST_PID" 2>/dev/null; wait "$LAST_PID" 2>/dev/null
fi

# ---------------------------------------------------------------------------
section "21. fw list --json"
# ---------------------------------------------------------------------------
reload                                     # no rules, default settings
check "defaults: all settings default, no rules" sh -c "$FW list --json | python3 -c '
import json, sys
j = json.load(sys.stdin)
assert set(j) == {\"settings\", \"src_rules\", \"port_rules\"}, sorted(j)
assert [s[\"name\"] for s in j[\"settings\"]] == [\"ipv6\", \"pickup\", \"syn-rate\", \"syn-burst\", \"halfopen-max\"]
assert all(s[\"default\"] for s in j[\"settings\"]), j[\"settings\"]
v = {s[\"name\"]: s[\"value\"] for s in j[\"settings\"]}
assert v == {\"ipv6\": \"drop\", \"pickup\": \"strict\", \"syn-rate\": 100, \"syn-burst\": 200, \"halfopen-max\": 256}, v
assert j[\"src_rules\"] == [] and j[\"port_rules\"] == []'"
"$FW" add src 10.9.0.0/16 drop >/dev/null
"$FW" add src 10.9.1.2 pass >/dev/null
"$FW" add port udp 5353 drop >/dev/null
"$FW" set syn-rate 50 >/dev/null
"$FW" set halfopen-max off >/dev/null
"$FW" set ipv6 pass >/dev/null
check "rules and changed settings reported exactly" sh -c "$FW list --json | python3 -c '
import json, sys
j = json.load(sys.stdin)
s = {x[\"name\"]: x for x in j[\"settings\"]}
assert s[\"syn-rate\"][\"value\"] == 50 and not s[\"syn-rate\"][\"default\"], s
assert s[\"halfopen-max\"][\"value\"] == \"off\" and s[\"halfopen-max\"][\"text\"].startswith(\"off\"), s
assert s[\"ipv6\"][\"value\"] == \"pass\", s
assert s[\"syn-burst\"][\"default\"] and s[\"syn-burst\"][\"value\"] == 200, s
src = sorted((r[\"prefix\"], r[\"action\"]) for r in j[\"src_rules\"])
assert src == [(\"10.9.0.0/16\", \"drop\"), (\"10.9.1.2/32\", \"pass\")], src
assert j[\"port_rules\"] == [{\"proto\": \"udp\", \"port\": 5353, \"action\": \"drop\"}], j[\"port_rules\"]'"
check "text output unchanged in shape" sh -c "$FW list | grep -qx '  10.9.0.0/16 -> drop' && $FW list | grep -Eq '^  syn-rate +50 SYN/s per source\$'"
check_exit "list with unknown option rejected" 2 "$FW" list --xml
reload                                     # back to defaults for anything after

# ---------------------------------------------------------------------------
section "22. fw ct --json (connection-table summary)"
# ---------------------------------------------------------------------------
reload                                     # empty table
check "empty table: zero everywhere" sh -c "$FW ct --json | python3 -c '
import json, sys
j = json.load(sys.stdin)
assert j[\"capacity\"] == 65536 and j[\"total\"] == 0 and j[\"top_sources\"] == [], j
assert set(j[\"by_state\"]) == {\"SYN_SENT\", \"SYN_RECV\", \"ESTABLISHED\", \"FIN_WAIT\", \"CLOSED\"}, j
assert not any(j[\"by_state\"].values()), j'"
# 5 SYNs from a spoofed source nobody answers ARP for: 5 half-open entries,
# all counted against 10.0.0.4's cap (see section 18).
hp -S -c 5 -i u1000 -a 10.0.0.4 -s 51000 -p 9002 10.0.0.1
check "5 half-open from 10.0.0.4: by_state and top source exact" sh -c "$FW ct --json | python3 -c '
import json, sys
j = json.load(sys.stdin)
assert j[\"by_state\"][\"SYN_SENT\"] == 5 and j[\"total\"] == 5, j
assert j[\"top_sources\"] == [{\"addr\": \"10.0.0.4\", \"conns\": 5, \"halfopen\": 5, \"counted\": 5}], j'"
check "text and JSON agree on the count" sh -c "[ \$($FW ct | tail -1 | cut -d' ' -f1) -eq 5 ]"
check_exit "ct with unknown option rejected" 2 "$FW" ct --xml
reload

# ---------------------------------------------------------------------------
section "23. half-open cap also covers entries created while it was off"
# ---------------------------------------------------------------------------
# Found by the attack demo (milestone 8): entries created with the cap off
# carry no CT_HO_COUNTED bit; a later SYN on the same 4-tuple matched the
# existing entry and passed without any cap check.
reload
check "set halfopen-max off" "$FW" set halfopen-max off
begin
hp -S -c 5 -i u1000 -a 10.0.0.7 -s 52000 -p 9002 10.0.0.1   # ports 52000-52004
finish
expect ct_new = 5                          # 5 half-open, none counted
check "set halfopen-max 2" "$FW" set halfopen-max 2
begin
hp -S -c 5 -i u1000 -a 10.0.0.7 -s 52000 -p 9002 10.0.0.1   # the SAME 5 tuples
finish
expect ct_new = 0                          # existing entries, nothing new
expect halfopen_limited = 3                # 2 slots taken, 3 refused
check "fw ct --json: 10.0.0.7 has 5 half-open, 2 counted" sh -c "$FW ct --json | python3 -c '
import json, sys
s = json.load(sys.stdin)[\"top_sources\"]
assert s == [{\"addr\": \"10.0.0.7\", \"conns\": 5, \"halfopen\": 5, \"counted\": 2}], s'"
begin                                      # again: counted ones pass (retransmits),
hp -S -c 5 -i u1000 -a 10.0.0.7 -s 52000 -p 9002 10.0.0.1   # uncounted ones still refused
finish
expect halfopen_limited = 3
check "set halfopen-max default" "$FW" set halfopen-max default

# ---------------------------------------------------------------------------
printf '\n%s%d passed, %d failed, %d skipped%s  (%ds)\n' \
    "$B" "$PASSED" "$FAILED" "$SKIPPED" "$N" "$SECONDS"
if ((FAILED)); then
    printf '%sFailed checks:%s\n' "$R" "$N"
    printf '  - %s\n' "${FAILED_NAMES[@]}"
    echo "See docs/TROUBLESHOOTING.md (section 3: reading counter deltas)."
    exit 1
fi
exit 0
