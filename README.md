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
| 4 | User-space control CLI | In progress (load/unload/stats) |
| 5 | Connection tracking | — |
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
sudo ./fw load veth0           # attach (generic XDP), pin maps in /sys/fs/bpf/xdp_fw
sudo ./fw stats
sudo ./fw unload veth0         # detach and remove maps (rules are lost)
```
Remove the network with `sudo ./setup_net.sh down`.

## Rules (raw bpftool, until `fw add/del` exist)

Source rules are CIDR prefixes (longest match wins); port rules match
(protocol, destination port). No match = allow; DROP from either table drops.

```bash
# drop 10.0.0.0/24      key = prefixlen (LE u32) + address (network order)
sudo bpftool map update name src_rules key hex 18 00 00 00 0a 00 00 00 value hex 01 00 00 00
# allow 10.0.0.2/32 as an exception
sudo bpftool map update name src_rules key hex 20 00 00 00 0a 00 00 02 value hex 00 00 00 00
sudo bpftool map dump name src_rules
# drop TCP to port 9000   key = proto (06) + pad (00) + port in network order (23 28)
sudo bpftool map update name port_rules key hex 06 00 23 28 value hex 01 00 00 00
sudo bpftool map dump name stats   # 0 non-IPv4, 1 TCP, 2 UDP, 3 ICMP, 4 other, 5 malformed, 6 dropped, 7 fragment
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Glossary](docs/GLOSSARY.md)
- [Decision log](docs/DECISIONS.md)
- Milestones: [1](docs/milestones/01-toolchain-and-packet-counter.md) ·
  [2](docs/milestones/02-packet-parsing.md) ·
  [3](docs/milestones/03-stateless-rules.md) ·
  [4](docs/milestones/04-control-cli.md)

## Results

Benchmarks pending (milestone 9).
