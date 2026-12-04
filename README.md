# XDP Stateful Firewall

A high-performance firewall written in eBPF and attached at the XDP hook, the
earliest point in the Linux receive path. The goal is stateful filtering
(connection tracking, SYN-flood mitigation, rate limiting) benchmarked against
iptables and nftables.

## Status

| # | Milestone | Status |
|---|---|---|
| 1 | Toolchain + XDP packet counter | Done |
| 2 | Safe packet parsing (Ethernet → IPv4 → TCP/UDP) | Done (TCP + UDP) |
| 3 | Stateless rules in BPF maps | Done (CIDR source + TCP/UDP port rules) |
| 4 | User-space control CLI | Done (`load/unload/stats/add/del/list/ct`) |
| 5 | Connection tracking | Done (both directions, TCP state machine, enforcement, per-state timeouts) |
| 5.5 | Hardening: debug flag, IPv6 policy, loose pickup, automated tests | Done |
| 6 | SYN-flood mitigation + rate limiting | Done (per-source SYN rate limit, half-open cap, flood demo with measurements) |
| 7 | Live web dashboard | Done (`fw stats/list/ct --json`, SSE server, page with drops, traffic, conntrack, settings) |
| 8 | Attack demo | Done (5-phase demo, one-command recording setup, talk track) |
| 9 | Benchmarks vs iptables/nftables | WSL2 results done ([summary](#results)); native Linux numbers open |
| 10 | Report, diagrams, demo video | — |

### Known weak points (all fixed in milestone 5.5, 2026-11-29)
1. ~~UDP is unfiltered~~: UDP parsing + port rules done and tested (2026-11-29).
2. ~~`fw del` not implemented~~: done and tested (2026-11-29).
3. ~~Milestone 5 step 4 is untested~~: all five checks of the
   [step 4 test plan](docs/milestones/05-connection-tracking.md) passed (2026-11-29).
4. ~~`bpf_printk` runs on every TCP packet~~: now only with
   `fw load <if> --debug`; zero cost when off (done and tested 2026-11-29;
   see [milestone 5.5](docs/milestones/05.5-hardening.md)).
5. ~~IPv6 bypasses the firewall~~: IPv6 now dropped by default; ARP still
   passes; `fw set ipv6 pass` allows it at runtime (done and tested
   2026-11-29; see [milestone 5.5](docs/milestones/05.5-hardening.md)).
6. ~~No automated tests~~: `sudo tests/run.sh`, 16 sections, ~90 checks
   (2026-11-29).
7. ~~Strict pickup kills existing connections~~: `fw set pickup loose`
   adopts mid-stream connections at runtime; strict stays the default
   (2026-11-29, tested by `tests/run.sh`).

## Requirements

- Linux kernel with BTF (developed on WSL2, kernel 6.6; XDP in generic mode)
- clang/LLVM, libbpf-dev, bpftool, iproute2

## Setup

```bash
sudo ./setup_net.sh            # veth0 (10.0.0.1, fd00::1) <-> veth1 (10.0.0.2, fd00::2, netns "test")
make                           # builds xdp_fw.o, xdp_fw.skel.h, fw
sudo ./fw load veth0           # attach XDP (ingress) + TC (egress), pin maps in /sys/fs/bpf/xdp_fw
                               #   add --debug for per-packet tracing in trace_pipe
sudo ./fw stats
sudo ./fw unload veth0         # detach both and remove maps (rules are lost)
```
Remove the network with `sudo ./setup_net.sh down`.

## Rules

Source rules are CIDR prefixes (longest match wins); port rules match
(protocol, destination port). No match = allow; DROP from either table drops.
Then the stateful check: inbound TCP must belong to a tracked connection or be
a new SYN, otherwise it's dropped.

```bash
sudo ./fw add src 10.0.0.0/24 drop     # block a subnet
sudo ./fw add src 10.0.0.2 pass        # except one host (/32)
sudo ./fw add port tcp 22 drop         # block TCP to port 22
sudo ./fw add src 0.0.0.0/0 drop       # default-deny (longer prefixes override)
sudo ./fw del src 10.0.0.0/24          # remove exactly that rule (the /32 stays)
sudo ./fw del port tcp 22
sudo ./fw set ipv6 pass                # IPv6 is dropped by default (no IPv6 parser); allow it uninspected
sudo ./fw set pickup loose             # adopt connections opened before fw load (default: strict)
sudo ./fw set syn-rate 100             # new-connection SYNs per second per source IP (default 100; off = no limit)
sudo ./fw set syn-burst 200            # SYNs a source may send back-to-back (default 200)
sudo ./fw set halfopen-max 256         # unfinished handshakes a source may hold (default 256; off = no cap)
sudo ./fw list
sudo ./fw list --json   # settings (effective values) + rules as one JSON line
sudo ./fw stats --json   # same counters as one JSON line + CLOCK_MONOTONIC timestamp (for programs)
sudo ./fw stats   # non_ipv4 tcp udp icmp other_l4 malformed dropped fragment ct_new ct_invalid ct_expired ipv6_dropped ct_adopted syn_limited halfopen_limited
sudo ./fw ct      # tracked TCP connections: state, packets, age, idle, ttl
sudo ./fw ct --json   # summary: totals by state, top 5 initiators with half-open counts
```

## Testing

```bash
make                  # as your user
sudo tests/run.sh     # ~30 s, ~159 checks: recreates the network, sends known packets, checks counters
```
Exit code 0 = everything passed. On failure it prints which counters moved
instead; see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).
Coverage is listed in [milestone 5.5, step 4](docs/milestones/05.5-hardening.md#step-4-automated-end-to-end-tests).

## Dashboard

```bash
sudo ./fw load veth0
sudo dashboard/server.py        # then open http://localhost:8080/ (works from the Windows browser on WSL2)
sudo demo/traffic.sh            # another terminal: ping, TCP, UDP + a short SYN flood every 20 s (Ctrl-C stops)
```
Shows firewall status, drops per second (and the main reason), drops by
reason and traffic by protocol over the last 60 s, current settings and
rules, the connection table (by state, top initiators vs the half-open
cap), and every counter in a table; light and dark mode. Data is pushed once a second (Server-Sent
Events); the server listens on 127.0.0.1 only. Run `demo/syn_flood.sh` in
another terminal to watch a flood being dropped. API: `GET /api/stats` (latest snapshot), `GET /events` (stream).

## Attack demo

```bash
sudo dashboard/server.py                 # terminal 1: http://localhost:8080/
sudo demo/attack_demo.sh [--step]        # terminal 2: 5 captioned phases, ~80 s
```
Baseline → SYN flood with the firewall's limits off (the real user is
locked out) → limits on (flood dropped in XDP, user back) → flood from 8
spoofed sources (locked out again) → Linux SYN cookies as the backstop.
A status line per second shows the real user's connects; everything it
changes is restored on exit. To record or present it, `sudo demo/record.sh`
sets everything up in one command ([what to say](docs/DEMO_SCRIPT.md)).
Details: [milestone 8](docs/milestones/08-attack-demo.md).

## SYN-flood demo

```bash
sudo demo/syn_flood.sh --no-syncookies   # firewall alone (cookies restored afterwards)
sudo demo/syn_flood.sh                   # with Linux SYN cookies (default)
```
Floods 10.0.0.1:9000 with `hping3 --flood` from spoofed sources while a
legitimate client keeps connecting; compares no firewall, firewall, and
firewall vs 8 spoofed sources. See [results](#results).

## Benchmark

```bash
sudo apt update; sudo apt install iperf3 iptables nftables conntrack hping3
sudo ./setup_net.sh
sudo bench/compare.sh --duration 5 --reps 1   # quick check
sudo bench/compare.sh                         # full run
```
Runs the same traffic (no attack, UDP floods, SYN floods) against no firewall,
iptables, nftables and this firewall, all with the same policy, and prints
medians. Method and limits: [milestone 9](docs/milestones/09-benchmarks.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Troubleshooting and debugging](docs/TROUBLESHOOTING.md): start here when something breaks
- [Glossary](docs/GLOSSARY.md)
- [Decision log](docs/DECISIONS.md)
- Milestones: [1](docs/milestones/01-toolchain-and-packet-counter.md) ·
  [2](docs/milestones/02-packet-parsing.md) ·
  [3](docs/milestones/03-stateless-rules.md) ·
  [4](docs/milestones/04-control-cli.md) ·
  [5](docs/milestones/05-connection-tracking.md) ·
  [5.5](docs/milestones/05.5-hardening.md) ·
  [6](docs/milestones/06-syn-flood-and-rate-limiting.md) ·
  [7](docs/milestones/07-live-dashboard.md) ·
  [8](docs/milestones/08-attack-demo.md) ·
  [9](docs/milestones/09-benchmarks.md)
- [Demo script](docs/DEMO_SCRIPT.md): what to do and say when presenting

## Results

**SYN flood (milestone 6, WSL2, generic XDP, SYN cookies off, 8 s flood):**

| Scenario | Flood SYNs | Dropped in XDP | Legit client connects |
|---|---:|---:|---:|
| No firewall, 1 spoofed source | 3.5 M | – | 0 % (all timed out) |
| Firewall, 1 spoofed source | 4.4 M | 99.99 % | 100 %, 0.2 ms |
| Firewall, 8 spoofed sources | 16.5 M | 99.99 % | 0 % (per-source limits ×8) |

With SYN cookies on, the legit client gets 100 % in all three; the firewall
roughly halves softirq CPU per flood packet. Details and caveats:
[milestone 6, step 3](docs/milestones/06-syn-flood-and-rate-limiting.md#step-3-flood-demo-and-measurements).

**Against iptables and nftables (milestone 9, WSL2, generic XDP, median of 3 runs):**

| | No firewall | iptables | nftables | **XDP** |
|---|---:|---:|---:|---:|
| CPU time per dropped packet, 1 blocked address | 1166 ns* | 627 ns | 479 ns | **405 ns** |
| same, 1000 blocked addresses | 1398 ns* | 6916 ns | 637 ns | **341 ns** |
| Softirq CPU, SYN flood from 8 sources (100% = 1 CPU) | 398% | 227% | 209% | **168%** |
| User connects, SYN flood, SYN cookies off | 0% | 100% | 100% | 100% |

\* not dropped: delivered to the UDP service.

All three protect equally well; XDP does it with less CPU. With one blocked
address, XDP and nftables are too close to call. Ranges, method and limits:
[milestone 9](docs/milestones/09-benchmarks.md).
