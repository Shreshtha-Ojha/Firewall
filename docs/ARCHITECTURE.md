# Architecture

_Current as of milestone 6 step 2 (per-source half-open cap). Milestone 5 complete and tested. UDP parsing and `fw del` done and tested. For failures see [TROUBLESHOOTING.md](TROUBLESHOOTING.md)._

## Components

| Component | Where it runs | What it does |
|---|---|---|
| `xdp_fw.c` → `xdp_fw.o`: `xdp_fw` | Kernel, XDP hook on `veth0` ingress (generic mode) | Parses each received packet, applies rules, returns a verdict, records connections, updates counters |
| `xdp_fw.c` → `xdp_fw.o`: `tc_egress` | Kernel, TC `clsact` egress on `veth0` | Observes packets the host sends; records them in `conntrack`; never drops |
| BPF maps (`stats`, `src_rules`, `port_rules`, `conntrack`) | Kernel memory | Shared state between the program and user space |
| `fw_common.h` | Both | Shared map key/value layouts, actions, stat indices |
| `fw` (`fw.c` + generated `xdp_fw.skel.h`) | User space (root) | Loads/attaches both programs (BPF object embedded), pins maps; stats, rule add/list, conntrack listing |
| `/sys/fs/bpf/xdp_fw/` | bpffs | Pinned maps: how separate `fw` invocations find the same maps |
| `bpftool` | User space | Debugging and inspecting raw map contents |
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
    L -- pin --> P["/sys/fs/bpf/xdp_fw/{stats,src_rules,port_rules,conntrack,config}"]
    L -- "bpf_xdp_attach (netlink)" --> V[veth0 XDP hook]
    L -- "bpf_tc_attach (clsact egress)" --> TE[veth0 TC egress]
    S["fw stats / list / ct --json"] -- bpf_obj_get --> P
    D["dashboard/server.py<br/>(poller thread)"] -- "runs all three every 1 s" --> S
    B["browser: dashboard/index.html<br/>(rates, charts, table)"] -- "GET /events (SSE)" --> D
    P -. refers to .-> K
    U["fw unload veth0"] -- detach + unlink pins --> V
    U -- detach our filter --> TE
```

## Test topology

```
        default netns (host)                      netns "test"
  ┌───────────────────────────┐            ┌──────────────────────┐
  │  veth0  10.0.0.1/24       │◀══════════▶│  veth1  10.0.0.2/24  │
  │         fd00::1/64        │            │         fd00::2/64   │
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
    B -- yes --> C{EtherType}
    C -- "IPv6 (0x86DD)" --> V6{config&#91;IPV6_ALLOW&#93;?}
    V6 -- "1 (fw set ipv6 pass)" --> N6[stats.non_ipv4++<br/>XDP_PASS uninspected]
    V6 -- "0 (default)" --> D6[stats.non_ipv4++, ipv6_dropped++<br/>XDP_DROP]
    C -- "other (ARP, ...)" --> N[stats.non_ipv4++<br/>XDP_PASS]
    C -- "IPv4 (0x0800)" --> D
    D{IPv4 header in bounds<br/>and IHL valid?}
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
    P -- no --> SL{SYN w/o ACK and<br/>source over its rate?<br/>syn_rate GCRA}
    SL -- yes --> SLD[stats.syn_limited++<br/>XDP_DROP]
    SL -- no --> CT{ct_track: live entry,<br/>or new SYN?}
    CT -- "new SYN, source at halfopen-max" --> HOD[stats.halfopen_limited++<br/>XDP_DROP]
    CT -- yes --> TP[update/create entry<br/>XDP_PASS]
    CT -- "no; loose pickup and ACK w/o SYN/RST" --> AD[adopt as ESTABLISHED<br/>stats.ct_adopted++<br/>XDP_PASS]
    CT -- no --> CI[stats.ct_invalid++<br/>XDP_DROP]
    F -- UDP --> UH{UDP header<br/>in bounds?}
    UH -- no --> M
    UH -- yes --> UC[stats.udp++] --> UP{port_rules&#91;UDP, dport&#93;<br/>== DROP?}
    UP -- yes --> X
    UP -- no --> UPASS[XDP_PASS]
    F -- ICMP --> I[stats.icmp++<br/>XDP_PASS]
    F -- other --> O[stats.other_l4++<br/>XDP_PASS]
```

## Egress path (packets the host sends)

```mermaid
flowchart TD
    S[Host sends packet on veth0] --> TC[TC egress: tc_egress]
    TC --> Q{IPv4, not a later fragment,<br/>TCP header in bounds?}
    Q -- no --> OK[TC_ACT_OK]
    Q -- yes --> R[ct_track: update entry,<br/>or create on SYN w/o ACK] --> OK
```
Both programs share the same `conntrack` map (same BPF object), so a
connection the host opens on egress is recognised when replies arrive at XDP.

## Maps

| Map | Type | Key | Value | Written by | Read by |
|---|---|---|---|---|---|
| `stats` | `ARRAY`, 15 entries (`STAT_MAX`) | `__u32` index (`enum stat_idx`) | `__u64` counter | XDP program (atomic add) | user space |
| `src_rules` | `LPM_TRIE`, ≤1024 entries, `BPF_F_NO_PREALLOC` | `{__u32 prefixlen (host order); __u32 addr (network order)}` | `__u32` action: 0 PASS, 1 DROP | user space | XDP program |
| `port_rules` | `HASH`, ≤1024 entries | `{__u8 proto; __u8 pad=0; __u16 dport (network order)}` | `__u32` action | user space | XDP program |
| `conntrack` | `LRU_HASH`, 65,536 entries | `ct_key` (16 B): normalised `{addr_lo, addr_hi, port_lo, port_hi, proto, pad[3]}`, network order | `ct_entry` (40 B): created/last-seen ns, packets per direction, packed `state` (TCP state + FIN bits + `CT_HO_COUNTED`, CAS-updated), `orig_is_lo` | XDP + TC programs | user space (`fw ct`) |
| `config` | `ARRAY`, `CFG_MAX` (5) entries | `__u32` index (`enum cfg_idx`) | `__u32` setting. `CFG_IPV6_ALLOW`: 0 drop (default), 1 pass. `CFG_CT_LOOSE`: 0 strict (default), 1 loose. `CFG_SYN_RATE`: SYN/s per source, 0 = default 100, `0xFFFFFFFF` = off. `CFG_SYN_BURST`: 0 = default 200. `CFG_HALFOPEN_MAX`: 0 = default 256, `0xFFFFFFFF` = off | user space (`fw set`) | XDP + TC programs |
| `halfopen` | `LRU_HASH`, 65,536 entries | `__u32` initiator IPv4 (network order) | `__u64`: low 32 bits = half-open connections it holds, high 32 bits = time of last reservation (units of 2³⁰ ns); CAS-updated; count treated as 0 after ~32 s without reservations | XDP + TC (release happens on either hook) | (debugging: `bpftool map dump`) |
| `syn_rate` | `LRU_HASH`, 65,536 entries | `__u32` source IPv4 (network order) | `__u64` GCRA theoretical arrival time (ns, `CLOCK_MONOTONIC`), CAS-updated | XDP program | (debugging: `bpftool map dump`) |

`stats` indices: 0 non-IPv4, 1 TCP, 2 UDP, 3 ICMP, 4 other L4, 5 malformed,
6 dropped, 7 non-first fragment, 8 conntrack entries created,
9 TCP with no connection (dropped), 10 entries expired, 11 IPv6 dropped by
policy, 12 connections adopted (loose pickup), 13 SYNs dropped by the
per-source rate limit, 14 SYNs dropped by the per-source half-open cap.

Every `config` setting is defined so that **0 is the safe value**: a fresh
array map is zero-filled, so the firewall fails closed even if `fw` never
writes it. For numeric settings, 0 means "built-in default" (so the SYN
limit is on without setup) and `CFG_OFF` disables.

**Internal (not pinned):** `xdp_fw.rodata`, created by libbpf from the
program's `const` globals and `bpf_printk` format strings. It holds
`fw_debug`, set by `fw load ... --debug` before load and then frozen, so the
verifier treats it as a constant and removes the tracing code when it's 0.
Changing it requires a reload.

## Rule semantics

- **EtherType policy:** IPv4 is inspected (everything below). IPv6 is
  **dropped** by default because there is no IPv6 parser, so passing it would
  bypass every rule; `fw set ipv6 pass` lets it through uninspected. ARP and
  other EtherTypes pass (ARP is required for IPv4 to work).
- Default **allow** (IPv4): a packet with no matching rule is passed.
- Source-address rules are CIDR prefixes; the **longest matching prefix** wins.
- Then protocol + destination-port rules (exact match). A DROP from either
  table drops; a source PASS is only an exception to a source DROP.
- Malformed packets are dropped. Non-first IP fragments are passed without
  L4 inspection.
- TCP packets that pass the rules are recorded in `conntrack`. Ingress via
  XDP, egress via TC. Each entry follows a flags-only TCP state machine:
  SYN_SENT → SYN_RECV → ESTABLISHED → FIN_WAIT → CLOSED (RST → CLOSED).
- **SYN rate limit (inbound TCP, after the port rules):** each source IP may
  send `syn-burst` SYNs-without-ACK back-to-back and `syn-rate` per second
  sustained (default 200 / 100/s); excess SYNs are dropped (`syn_limited`)
  before they can create conntrack state. GCRA, one CAS-updated timestamp per
  source.
- **Half-open cap (inbound SYNs creating an entry):** a source may hold at
  most `halfopen-max` connections in `SYN_SENT`/`SYN_RECV` (default 256);
  further SYNs are dropped (`halfopen_limited`). A slot is released exactly
  once, by the state CAS that leaves half-open (flag `CT_HO_COUNTED` in the
  state word), or by the successful expiry delete; LRU-eviction leaks are
  healed by a reset after ~32 s without reservations.
- **Stateful policy (inbound TCP):** pass if the packet belongs to a live
  connection or is a SYN without ACK; otherwise drop (`ct_invalid`).
- **Pickup:** strict by default (connections older than the current table
  are not adopted). `fw set pickup loose`: an ACK without SYN/RST of an
  unknown connection creates an ESTABLISHED entry (`ct_adopted`), on either
  hook.
- **Timeouts:** idle limit per state (half-open 30 s, established 1 h,
  FIN_WAIT 60 s, CLOSED 10 s), enforced lazily on lookup; LRU bounds memory.
- Egress (TC) only observes; it never drops.

## Not yet built

Benchmark results (M9; the tool, `bench/compare.sh`, exists), report and video
(M10).

## Demo and benchmark tools

Neither is part of the firewall; both drive it only through `fw`.

```
demo/record.sh --> setup_net.sh, fw load, dashboard/server.py
               \-> demo/attack_demo.sh --> hping3 + legit_live.py (netns test)

bench/compare.sh --> one of: nothing | iptables | nft | fw load
                 --> hping3 + iperf3 + legit_client.py (netns test)
                 --> bench/out/*.jsonl --> bench/report.py --> tables
```

## Defence in layers (measured, milestone 6 step 3)

```mermaid
flowchart LR
    F[SYN flood] --> X{XDP: per-source<br/>rate limit}
    X -- over rate: drop<br/>~99.9% --> D1[(syn_limited)]
    X --> H{XDP: per-source<br/>half-open cap}
    H -- over cap: drop --> D2[(halfopen_limited)]
    H --> K{Kernel SYN queue}
    K -- full: SYN cookies<br/>or drop --> C[(cookies / ListenDrops)]
    K --> L[listener]
```

One spoofed source is stopped completely by the XDP layers (its half-open
count stays below the kernel's limit). N spoofed sources get N × the
per-source allowance and can still fill the queue; SYN cookies are the
backstop. Numbers: [milestone 6, step 3](milestones/06-syn-flood-and-rate-limiting.md#step-3-flood-demo-and-measurements).
