# Milestone 5 — Connection tracking (stateful filtering)

**Status:** in progress.
- Step 1 — conntrack table, normalised flow key, XDP records TCP flows from a
  SYN (observe only), `fw conntrack`: done, tested on veth0.
- Step 2 — TC egress program feeds the same table (see our outgoing packets):
  done, tested on veth0.
- Step 3 — TCP state machine.
- Step 4 — enforcement (drop packets of unknown connections) + timeouts.

## Goal

Stateless rules judge each packet alone. They can't express the policy most
firewalls actually want: **"allow packets that belong to a known connection;
drop the rest."** That needs memory of connections — connection tracking.

What it enables:
- Drop stray ACK/RST/FIN packets that belong to no connection (port scans,
  spoofed packets).
- Allow replies to connections the host opened without opening ports for them.
- Distinguish half-open from established connections — the basis of SYN-flood
  defence (milestone 6).

## Concepts

### The 5-tuple
A connection is identified by (source IP, source port, destination IP,
destination port, protocol). Packets of the same connection travelling in
opposite directions have the *swapped* tuple:
```
A→B: (10.0.0.2, 41000, 10.0.0.1, 9000, TCP)
B→A: (10.0.0.1, 9000, 10.0.0.2, 41000, TCP)
```

### TCP connection lifecycle (just enough for step 1)
TCP opens a connection with a three-way handshake:
```
client → server   SYN            "let's connect"          (SYN=1, ACK=0)
server → client   SYN-ACK        "ok"                     (SYN=1, ACK=1)
client → server   ACK            "connected"              (SYN=0, ACK=1)
```
Every later packet has ACK set. So **SYN without ACK** is the one packet that
legitimately *starts* a connection. It closes with FIN exchanges or an RST.

### Normalising the key
Both directions must find the same table entry. Options:
- **Two lookups**: try the forward tuple, on a miss try the reversed one.
- **Normalise** (chosen): always store the endpoint with the smaller
  (addr, port) first — `lo` — and the other as `hi`. Both directions produce an
  identical key → one lookup. The entry records which side initiated
  (`orig_is_lo`), so per-direction counters still work.

The comparison uses the raw network-order integers. The order is meaningless
numerically but **consistent**, which is all normalisation needs — and it
avoids byte swaps on every packet.

### LRU hash maps
`BPF_MAP_TYPE_LRU_HASH` behaves like a hash map, except that when it's full an
insert **evicts the least recently used entry** instead of failing.

Why this matters: with a plain `HASH`, a SYN flood fills the table with junk
entries; once full, every insert fails and no legitimate connection can be
tracked again — the firewall's own table becomes the denial of service. With
LRU the table never jams. A flood can still evict real entries; milestone 6
addresses that (SYN cookies / rate limiting).

Detail: the kernel's LRU keeps per-CPU free lists by default, so eviction can
begin slightly before the map is completely full. That's expected behaviour.

### Monotonic time in BPF
`bpf_ktime_get_ns()` returns nanoseconds since boot (`CLOCK_MONOTONIC`), which
never jumps backwards when the wall clock is changed. User space reads the same
clock with `clock_gettime(CLOCK_MONOTONIC)`, so it can compute an entry's age.

### Step 2: the TC hook
Linux **traffic control (TC)** is the queueing/classification layer every
packet passes on its way in or out of an interface. BPF programs of type
`BPF_PROG_TYPE_SCHED_CLS` ("scheduler classifier", section `SEC("tc")`) can be
attached there, on **ingress or egress**. Compared with XDP:

| | XDP | TC |
|---|---|---|
| Directions | ingress only | ingress and egress |
| Position | earliest (driver, or just after skb creation in generic mode) | later, on the `sk_buff` |
| Context | `struct xdp_md` | `struct __sk_buff` (more metadata) |
| Return codes | `XDP_PASS`/`DROP`/... | `TC_ACT_OK`/`TC_ACT_SHOT`/... |

TC programs live inside a special queueing discipline (**qdisc**) called
**`clsact`**, which exists purely to host classifiers on both directions.
libbpf's `bpf_tc_hook_create` adds it; `bpf_tc_attach` installs a program as a
filter identified by a **handle** and **priority**.

Packet access in TC uses the same `data`/`data_end` idiom. One difference:
an `sk_buff` can be **non-linear** (part of the data in separate pages), and
`data_end` only covers the linear part. Locally generated TCP packets have
their headers in the linear part, so bounds checks pass; if they ever didn't,
`bpf_skb_pull_data()` can linearise the headers.

Kernel 6.6 also has **TCX**, a newer `bpf_link`-based TC attach. We use classic
netlink TC because, like our XDP attach, it persists after the loader exits.

### Step 2: two programs, one object, shared maps
Both `xdp_fw` and `tc_egress` are in `xdp_fw.c`, so they're in one BPF object.
All programs of an object reference the *same* map instances, so the TC
program's writes to `conntrack` are immediately visible to the XDP program.

## Files changed

| File | Change | Why |
|---|---|---|
| `fw_common.h` | `struct ct_key`, `struct ct_entry`, `CT_MAX_ENTRIES`, `STAT_CT_NEW`, `_Static_assert` layout checks | Shared conntrack layouts; build fails if padding appears |
| `xdp_fw.c` | `conntrack` LRU map, `ct_track()` helper, call from the TCP path | Record flows |
| `fw.c` | `conntrack` added to pinned maps; `ct_new` stat name; `fw conntrack` / `fw ct` | Inspect the table |
| `xdp_fw.c` (step 2) | Parsing moved into `parse_ipv4()` + `is_later_fragment()`; new `SEC("tc") tc_egress` | Share parsing; record outgoing packets |
| `fw.c` (step 2) | `tc_attach_egress()` / `tc_detach_egress()`; load attaches both programs (rolls back XDP if TC fails); unload detaches both | Manage the second hook |

## Code walkthrough

```c
struct ct_key {
    __u32 addr_lo, addr_hi;
    __u16 port_lo, port_hi;
    __u8  proto;
    __u8  pad[3];
};
_Static_assert(sizeof(struct ct_key) == 16, "ct_key layout");
```
16 bytes, explicit padding. `_Static_assert` is checked at compile time in
both the BPF and user-space builds, so a layout change that introduces hidden
padding breaks the build instead of silently breaking lookups.

```c
__u8 src_is_lo = saddr < daddr || (saddr == daddr && sport <= dport);
struct ct_key key = {};
```
`= {}` zero-initialises every member, including `pad`, so all 16 key bytes
are defined (required by the verifier and by the hash).

```c
struct ct_entry *e = bpf_map_lookup_elem(&conntrack, &key);
if (e) {
    e->last_seen_ns = now;
    if (src_is_lo == e->orig_is_lo) __sync_fetch_and_add(&e->pkts_orig, 1);
    else                            __sync_fetch_and_add(&e->pkts_reply, 1);
    return;
}
```
The lookup returns a pointer **into the map value**, so updates happen in
place — no `bpf_map_update_elem` needed for existing flows. Counters use atomic
adds (several CPUs may handle the same flow). `last_seen_ns` is a plain store:
if two CPUs race, either timestamp is acceptable.

```c
if (!is_new) return;
struct ct_entry new_e = { .created_ns = now, .last_seen_ns = now,
                          .pkts_orig = 1, .orig_is_lo = src_is_lo };
if (!bpf_map_update_elem(&conntrack, &key, &new_e, BPF_NOEXIST))
    count(STAT_CT_NEW);
```
- Only a SYN-without-ACK creates an entry.
- `BPF_NOEXIST`: if a retransmitted SYN on another CPU already inserted this
  flow, keep that entry instead of resetting its counters.

```c
ct_track(IPPROTO_TCP, ip->saddr, tcp->source, ip->daddr, tcp->dest,
         tcp->syn && !tcp->ack);
```
Called *after* the port-rule check: dropped packets must not create state.
`syn` and `ack` are 1-bit fields of `struct tcphdr`.

### Step 2: shared parser and TC program

```c
static __always_inline int parse_ipv4(void *data, void *data_end,
                                      struct iphdr **ipp, void **l4p)
```
The Ethernet + IPv4 parsing from milestone 2, unchanged, returning
`PARSE_OK` / `PARSE_NON_IPV4` / `PARSE_MALFORMED` and handing back the IP and
L4 pointers through out-parameters. Because it's inlined, the verifier still
tracks those pointers' proven ranges in the caller exactly as before.
It deliberately stops at L3: the XDP program must apply **source rules before
the fragment check** — otherwise a fragment from a blocked source would be
passed.

```c
SEC("tc")
int tc_egress(struct __sk_buff *skb)
{
    ...
    if (parse_ipv4(data, data_end, &ip, &l4) != PARSE_OK) return TC_ACT_OK;
    if (is_later_fragment(ip) || ip->protocol != IPPROTO_TCP) return TC_ACT_OK;
    struct tcphdr *tcp = l4;
    if ((void *)(tcp + 1) > data_end) return TC_ACT_OK;
    ct_track(IPPROTO_TCP, ip->saddr, tcp->source, ip->daddr, tcp->dest,
             tcp->syn && !tcp->ack);
    return TC_ACT_OK;
}
```
Observe only: every path returns `TC_ACT_OK` ("continue normally"). An
outgoing SYN from the host now creates the entry (host = initiator), and the
host's replies on inbound connections increment `pkts_reply`.

```c
LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_EGRESS);
bpf_tc_hook_create(&hook);                       // -EEXIST is fine
LIBBPF_OPTS(bpf_tc_opts, opts, .handle = 1, .priority = 1, .prog_fd = fd);
bpf_tc_attach(&hook, &opts);
```
`LIBBPF_OPTS` declares a zeroed, size-tagged options struct (libbpf's way of
keeping its API forward/backward compatible). The fixed handle/priority is our
filter's identity: unload queries (`bpf_tc_query`) and detaches exactly that
filter, leaving any other TC filters alone. The `clsact` qdisc itself is left
in place (harmless; `sudo tc qdisc del dev veth0 clsact` removes it).

If TC attach fails after XDP attached, `fw load` detaches XDP again so the
firewall is never left half-loaded.

`fw conntrack` walks the LRU map with `bpf_map_get_next_key` (same as
`fw list`) and prints initiator → responder using `orig_is_lo`.

## Design decisions

| Decision | Alternative | Why |
|---|---|---|
| Normalised key (one entry, one lookup) | Two lookups (forward, reverse); or two entries per connection (Linux conntrack style) | One lookup per packet; one entry to update; direction recovered from `orig_is_lo` |
| Compare raw network-order values for normalisation | Convert to host order first | Only consistency matters; saves swaps |
| `LRU_HASH` | `HASH` | A full `HASH` rejects inserts → a flood permanently blocks tracking |
| Create entries only on SYN (no ACK) | Create on any TCP packet | Stray/spoofed packets can't fill the table; matches TCP semantics |
| Track after rule checks | Track before | Dropped packets shouldn't consume table space |
| `BPF_NOEXIST` on create | `BPF_ANY` | Don't reset an entry created concurrently |
| 65,536 entries | Larger | Enough for the lab; ~56 B/entry + overhead. Revisit for benchmarks |
| Layout `_Static_assert`s | Trust the compiler | Kernel/user layout mismatches are silent otherwise |
| Egress observed with TC | XDP on the peer (veth1) inside the netns | TC egress is the standard pattern for "XDP has no egress"; works on real NICs too, where there is no peer interface |
| Both programs in one object | Separate objects sharing pinned maps | Maps shared automatically, one load, one verifier pass for both |
| Shared `parse_ipv4` stops at L3 | Shared parser that also handles fragments/L4 | XDP must check source rules before the fragment check |
| Classic netlink TC (clsact + filter) | TCX (`bpf_link`) | Persists after loader exits, consistent with the XDP attach |
| Fixed handle/priority, detach only ours | Destroy the whole clsact hook | Don't remove other people's TC filters |
| Egress program never drops | Also filter egress | Goal is protecting the host from inbound traffic |

## Problems hit

- Step 1: no verifier or load errors. Test output matched the predicted gaps
  exactly: the inbound connection was tracked with `pkts> 5` (SYN, ACK, data,
  FIN, ACK) and `pkts< 0`; the outbound connection to port 9001 got no entry
  (its SYN left via egress, and the returning SYN-ACK has ACK set so it may not
  create one).
- Step 2: verifier accepted `tc_egress` first time; both flows tracked with
  traffic in both directions (`pkts> 5`, `pkts< 3`).
- Step 2: the first `fw unload` (before any `clsact` qdisc existed) printed
  `libbpf: Kernel error message: Parent Qdisc doesn't exists`. Cause:
  `tc_detach_egress()` asks `bpf_tc_query` whether our filter exists; "no" is
  returned as a netlink error, and libbpf logs every kernel netlink error
  message. The result was handled correctly — the message was just noise.
  Fix: install a silent libbpf print callback (`libbpf_set_print`) around that
  one query only, so real errors (e.g. verifier logs on load) still print.

## Known limitations (addressed in later steps)

- ~~XDP sees only ingress~~ — fixed in step 2 by the TC egress program.
- No TCP state (half-open vs established vs closing) → step 3.
- Entries never expire except by LRU eviction → step 4.
- UDP isn't tracked (UDP parsing is still the milestone 2 exercise).

## How to test it

```bash
make
sudo ./fw unload veth0        # the stats map grew (STAT_CT_NEW): old pins are incompatible
sudo ./fw load veth0

# inbound connection: netns (client) -> host (server). The SYN arrives on veth0.
nc -l 9000 &
sudo ip netns exec test sh -c 'echo hi | nc -w2 10.0.0.1 9000'
sudo ./fw ct
# expected: tcp  10.0.0.2:<eph> -> 10.0.0.1:9000   pkts> ~4-5   pkts< 0
sudo ./fw stats              # ct_new 1

# outbound connection: host (client) -> netns (server). The SYN leaves via egress.
sudo ip netns exec test nc -l 9001 &
echo hi | nc -w2 10.0.0.2 9001
sudo ./fw ct                 # expected: NO new entry for port 9001 (the step 2 gap)
```
`pkts<` (reply direction) is 0 for the inbound connection because the host's
replies leave through egress, which XDP never sees — the same gap.

### Step 2: both directions

```bash
make
sudo ./fw unload veth0
sudo ./fw load veth0          # "attached to veth0: xdp_fw (...), tc_egress (TC egress)"
tc filter show dev veth0 egress   # our filter: handle 0x1, pref 1, bpf ... tc_egress

# inbound (netns -> host): now pkts< > 0 too
nc -l 9000 &
sudo ip netns exec test sh -c 'echo hi | nc -w2 10.0.0.1 9000'

# outbound (host -> netns): now tracked, host is the initiator
sudo ip netns exec test nc -l 9001 &
echo hi | nc -w2 10.0.0.2 9001

sudo ./fw ct
# expected (ports/numbers vary):
# tcp 10.0.0.2:<eph> -> 10.0.0.1:9000   pkts> ~5  pkts< ~4
# tcp 10.0.0.1:<eph> -> 10.0.0.2:9001   pkts> ~4  pkts< ~4
sudo ./fw unload veth0        # detaches XDP and TC
tc filter show dev veth0 egress   # empty
```

## Viva / interview questions

1. **What does connection tracking add over stateless rules?** Policy based on
   whether a packet belongs to a known connection (e.g. allow replies, drop
   stray ACKs).

2. **What is a 5-tuple, and how do the two directions relate?** (src IP,
   src port, dst IP, dst port, protocol); the reply direction has source and
   destination swapped.

3. **How do both directions find the same entry with one lookup?** Normalise
   the key by putting the smaller endpoint first; store which side initiated.

4. **Why compare network-order values when normalising?** Any consistent total
   order works; skipping conversion saves instructions.

5. **Why an LRU hash instead of a plain hash for conntrack?** A full plain hash
   rejects new entries, so a flood would stop all new tracking; LRU evicts.

6. **What's the downside of LRU under attack?** A flood can evict legitimate
   entries; needs SYN-flood defences on top.

7. **Why create entries only on SYN without ACK?** It's the only packet that
   legitimately starts a TCP connection; otherwise stray packets fill the table.

8. **Why can existing entries be updated without `bpf_map_update_elem`?** The
   kernel lookup returns a pointer into the map value; writes go directly to it.

9. **Why does an outbound connection not get tracked in step 1?** XDP only sees
   ingress; the opening SYN leaves via egress.

10. **What clock does `bpf_ktime_get_ns` use, and why does it matter?**
    `CLOCK_MONOTONIC`; it never jumps, and user space can compare against it.

11. **XDP has no egress hook. How do you see outgoing packets?** Attach a TC
    (`sched_cls`) program on egress; it can share maps with the XDP program.

12. **How do two BPF programs share a map?** Define both in the same object
    (they reference the same map instances), or pin the map and reuse it.

13. **What is the `clsact` qdisc?** A pseudo-qdisc that does no queueing; it
    only provides ingress/egress hook points for classifiers like BPF programs.

14. **Why might a TC program's bounds check fail on a valid packet?** The
    `sk_buff` may be non-linear; `data_end` covers only the linear part.
    `bpf_skb_pull_data()` linearises it.

15. **Why did the shared parser stop at L3?** XDP must apply source rules
    before passing fragments; moving the fragment check into the parser would
    let fragments from blocked sources through.
