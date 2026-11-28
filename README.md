# XDP Stateful Firewall

A high-performance firewall written in eBPF and attached at the XDP hook, the
earliest point in the Linux receive path. The goal is stateful filtering
(connection tracking, SYN-flood mitigation, rate limiting) benchmarked against
iptables and nftables.

## Status

| # | Milestone | Status |
|---|---|---|
| 1 | Toolchain + XDP packet counter | Done |
| 2 | Safe packet parsing (Ethernet → IPv4 → TCP/UDP) | Done except UDP |
| 3 | Stateless rules in BPF maps | In progress (CIDR source + TCP port rules; UDP pending) |
| 4 | User-space control CLI | In progress (load/unload/stats/add/list; del pending) |
| 5 | Connection tracking | In progress (TCP state machine, both directions via XDP + TC egress; observe only) |
| 6 | SYN-flood mitigation + rate limiting | — |
| 7 | Live web dashboard | — |
| 8 | Attack demo | — |
| 9 | Benchmarks vs iptables/nftables | — |
| 10 | Report, diagrams, demo video | — |

## Requirements

- Linux kernel with BTF (developed on WSL2, kernel 6.6; XDP in generic mode)
- clang/LLVM, libbpf-dev, bpftool, iproute2

## Setup

```bash
sudo ./setup_net.sh            # veth0 (10.0.0.1) <-> veth1 (10.0.0.2, netns "test")
make                           # builds xdp_fw.o, xdp_fw.skel.h, fw
sudo ./fw load veth0           # attach XDP (ingress) + TC (egress), pin maps in /sys/fs/bpf/xdp_fw
sudo ./fw stats
sudo ./fw unload veth0         # detach both and remove maps (rules are lost)
```
Remove the network with `sudo ./setup_net.sh down`.

## Rules

Source rules are CIDR prefixes (longest match wins); port rules match
(protocol, destination port). No match = allow; DROP from either table drops.

```bash
sudo ./fw add src 10.0.0.0/24 drop     # block a subnet
sudo ./fw add src 10.0.0.2 pass        # except one host (/32)
sudo ./fw add port tcp 22 drop         # block TCP to port 22
sudo ./fw add src 0.0.0.0/0 drop       # default-deny (longer prefixes override)
sudo ./fw list
sudo ./fw stats   # non_ipv4 tcp udp icmp other_l4 malformed dropped fragment ct_new
sudo ./fw ct      # tracked TCP connections
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Glossary](docs/GLOSSARY.md)
- [Decision log](docs/DECISIONS.md)
- Milestones: [1](docs/milestones/01-toolchain-and-packet-counter.md) ·
  [2](docs/milestones/02-packet-parsing.md) ·
  [3](docs/milestones/03-stateless-rules.md) ·
  [4](docs/milestones/04-control-cli.md) ·
  [5](docs/milestones/05-connection-tracking.md)

## Results

Benchmarks pending (milestone 9).
