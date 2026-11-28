# Architecture

_Current as of milestone 3, step 2._

## Components

| Component | Where it runs | What it does |
|---|---|---|
| `xdp_fw.c` → `xdp_fw.o` | Kernel, XDP hook on `veth0` (generic mode) | Parses each received packet, applies rules, returns a verdict, updates counters |
| BPF maps (`stats`, `src_rules`) | Kernel memory | Shared state between the program and user space |
| `bpftool` / `ip` | User space | Load/attach the program; read and write maps (a dedicated CLI replaces raw `bpftool` in milestone 4) |
| `setup_net.sh` | User space (root) | Creates the test network |

## Test topology

```
        default netns (host)                      netns "test"
  ┌───────────────────────────┐            ┌──────────────────────┐
  │  veth0  10.0.0.1/24       │◀══════════▶│  veth1  10.0.0.2/24  │
  │   └─ XDP: xdp_fw (ingress)│  veth pair │                      │
  └───────────────────────────┘            └──────────────────────┘
```
The program sees only packets **arriving at veth0**, i.e. sent from the
namespace (10.0.0.2 → 10.0.0.1).

## Packet path (per received packet)

```mermaid
flowchart TD
    A[Packet arrives on veth0] --> B{Ethernet header<br/>in bounds?}
    B -- no --> M[stats.malformed++<br/>XDP_PASS]
    B -- yes --> C{EtherType == IPv4?}
    C -- no --> N[stats.non_ipv4++<br/>XDP_PASS]
    C -- yes --> D{IPv4 header in bounds<br/>and IHL valid?}
    D -- no --> M
    D -- yes --> E[LPM lookup:<br/>src_rules&#91;saddr/32&#93;]
    E -- DROP --> X[stats.dropped++<br/>XDP_DROP]
    E -- no match / PASS --> F{protocol}
    F -- TCP --> G{TCP header<br/>in bounds?}
    G -- no --> M
    G -- yes --> T[stats.tcp++<br/>XDP_PASS]
    F -- UDP --> U[TODO: parse UDP<br/>XDP_PASS]
    F -- ICMP --> I[stats.icmp++<br/>XDP_PASS]
    F -- other --> O[stats.other_l4++<br/>XDP_PASS]
```

## Maps

| Map | Type | Key | Value | Written by | Read by |
|---|---|---|---|---|---|
| `stats` | `ARRAY`, 7 entries | `__u32` index (`enum stat_idx`) | `__u64` counter | XDP program (atomic add) | user space |
| `src_rules` | `LPM_TRIE`, ≤1024 entries, `BPF_F_NO_PREALLOC` | `{__u32 prefixlen (host order); __u32 addr (network order)}` | `__u32` action: 0 PASS, 1 DROP | user space | XDP program |

`stats` indices: 0 non-IPv4, 1 TCP, 2 UDP, 3 ICMP, 4 other L4, 5 malformed,
6 dropped.

## Rule semantics

- Default **allow**: a packet with no matching rule is passed.
- Source-address rules are CIDR prefixes; the **longest matching prefix** wins.
- Malformed packets are currently passed (to be revisited).

## Not yet built

User-space CLI (M4), connection tracking (M5), SYN-flood/rate limiting (M6),
dashboard (M7), attack demo (M8), benchmarks (M9).
