# Architecture

_Current as of milestone 4, step 1 (UDP port rules pending)._

## Components

| Component | Where it runs | What it does |
|---|---|---|
| `xdp_fw.c` → `xdp_fw.o` | Kernel, XDP hook on `veth0` (generic mode) | Parses each received packet, applies rules, returns a verdict, updates counters |
| BPF maps (`stats`, `src_rules`, `port_rules`) | Kernel memory | Shared state between the program and user space |
| `fw_common.h` | Both | Shared map key/value layouts, actions, stat indices |
| `fw` (`fw.c` + generated `xdp_fw.skel.h`) | User space (root) | Loads/attaches the program (BPF object embedded), pins maps, reads stats; rule commands next |
| `/sys/fs/bpf/xdp_fw/` | bpffs | Pinned maps: how separate `fw` invocations find the same maps |
| `bpftool` | User space | Still used for rule edits until `fw add/del` exist; debugging |
| `setup_net.sh` | User space (root) | Creates the test network |

## Build pipeline

```
xdp_fw.c + fw_common.h --clang -target bpf--> xdp_fw.o
xdp_fw.o --bpftool gen skeleton--> xdp_fw.skel.h   (embeds xdp_fw.o)
fw.c + fw_common.h + xdp_fw.skel.h --cc -lbpf--> fw
```

## Control plane

```mermaid
flowchart LR
    L["fw load veth0"] -- "open/load (verifier)" --> K[(kernel: xdp_fw prog + maps)]
    L -- pin --> P["/sys/fs/bpf/xdp_fw/{stats,src_rules,port_rules}"]
    L -- "bpf_xdp_attach (netlink)" --> V[veth0 XDP hook]
    S["fw stats"] -- bpf_obj_get --> P
    P -. refers to .-> K
    U["fw unload veth0"] -- detach + unlink pins --> V
```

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
    B -- no --> M[stats.malformed++<br/>XDP_DROP]
    B -- yes --> C{EtherType == IPv4?}
    C -- no --> N[stats.non_ipv4++<br/>XDP_PASS]
    C -- yes --> D{IPv4 header in bounds<br/>and IHL valid?}
    D -- no --> M
    D -- yes --> E[LPM lookup:<br/>src_rules&#91;saddr/32&#93;]
    E -- DROP --> X[stats.dropped++<br/>XDP_DROP]
    E -- no match / PASS --> FR{non-first<br/>fragment?}
    FR -- yes --> FP[stats.fragment++<br/>XDP_PASS]
    FR -- no --> F{protocol}
    F -- TCP --> G{TCP header<br/>in bounds?}
    G -- no --> M
    G -- yes --> T[stats.tcp++] --> P{port_rules&#91;TCP, dport&#93;<br/>== DROP?}
    P -- yes --> X
    P -- no --> TP[XDP_PASS]
    F -- UDP --> U[TODO: parse UDP<br/>+ port rules<br/>XDP_PASS]
    F -- ICMP --> I[stats.icmp++<br/>XDP_PASS]
    F -- other --> O[stats.other_l4++<br/>XDP_PASS]
```

## Maps

| Map | Type | Key | Value | Written by | Read by |
|---|---|---|---|---|---|
| `stats` | `ARRAY`, 8 entries | `__u32` index (`enum stat_idx`) | `__u64` counter | XDP program (atomic add) | user space |
| `src_rules` | `LPM_TRIE`, ≤1024 entries, `BPF_F_NO_PREALLOC` | `{__u32 prefixlen (host order); __u32 addr (network order)}` | `__u32` action: 0 PASS, 1 DROP | user space | XDP program |
| `port_rules` | `HASH`, ≤1024 entries | `{__u8 proto; __u8 pad=0; __u16 dport (network order)}` | `__u32` action | user space | XDP program |

`stats` indices: 0 non-IPv4, 1 TCP, 2 UDP, 3 ICMP, 4 other L4, 5 malformed,
6 dropped, 7 non-first fragment.

## Rule semantics

- Default **allow**: a packet with no matching rule is passed.
- Source-address rules are CIDR prefixes; the **longest matching prefix** wins.
- Then protocol + destination-port rules (exact match). A DROP from either
  table drops; a source PASS is only an exception to a source DROP.
- Malformed packets are dropped. Non-first IP fragments are passed without
  L4 inspection.

## Not yet built

User-space CLI (M4), connection tracking (M5), SYN-flood/rate limiting (M6),
dashboard (M7), attack demo (M8), benchmarks (M9).
