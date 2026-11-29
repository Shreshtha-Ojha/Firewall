# Milestone 5 — Connection tracking (stateful filtering)

**Status:** done (all four steps tested on veth0, 2026-11-29).
- Step 1 — conntrack table, normalised flow key, XDP records TCP flows from a
  SYN (observe only), `fw conntrack`: done, tested on veth0.
- Step 2 — TC egress program feeds the same table (see our outgoing packets):
  done, tested on veth0.
- Step 3 — TCP state machine (flags-based), updated lock-free with
  compare-and-swap: done, tested on veth0.
- Step 4 — enforcement (drop TCP of unknown connections) + per-state idle
  timeouts with lazy expiry: done, tested on veth0 (all five checks of the
  step 4 test plan passed).

If something breaks, start with [../TROUBLESHOOTING.md](../TROUBLESHOOTING.md),
section 6.2 ("`ct_invalid` rises") in particular.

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

### Step 3: the TCP state machine
Packet counts don't say *where* a connection is in its life, but policy
(step 4) and SYN-flood defence (milestone 6) depend on it: an established
connection may carry data; a half-open one (SYN, no reply) is what a flood
creates; a closed one should be forgotten quickly.

```
            orig SYN                 reply SYN+ACK              orig ACK
  (none) ───────────▶ SYN_SENT ─────────────────▶ SYN_RECV ───────────▶ ESTABLISHED
                                                                         │ FIN (either side)
   RST from either side, in any state ──▶ CLOSED                         ▼
   both sides' FINs seen (FIN_WAIT) ───▶ CLOSED  ◀────────────────── FIN_WAIT
   CLOSED + new orig SYN (port reused) ──▶ SYN_SENT
```
- "orig" / "reply" = direction relative to the initiator, known from
  `orig_is_lo`.
- The ACK that completes the handshake may carry a FIN too, so the FIN check
  runs after the handshake transitions, not instead of them.
- **Simplified on purpose.** Linux's conntrack has ~10 TCP states and, more
  importantly, validates **sequence numbers and windows**: a segment must fall
  inside the receiver's window to count. We only look at flags, so a blind
  attacker who guesses the 4-tuple could inject an RST and mark a connection
  CLOSED. Acceptable for this project; noted as a limitation.

### Step 3: concurrent updates and compare-and-swap
The XDP program (ingress) and the TC program (egress) can run **at the same
time on different CPUs** for the same connection. A state update is
read → compute → write; if two CPUs interleave, one transition is lost:
```
CPU A (ingress FIN)          CPU B (egress FIN)
read state = ESTABLISHED
                             read state = ESTABLISHED
write FIN_WAIT|FIN_ORIG
                             write FIN_WAIT|FIN_REPLY   ← A's FIN lost; never reaches CLOSED
```
Options:
- `bpf_spin_lock` in the map value. Only supported for some map types (plain
  hash/array and local storage), and per-packet locking costs more.
- **Compare-and-swap (CAS)** (chosen): `__sync_val_compare_and_swap(p, old, new)`
  atomically stores `new` only if `*p` still equals `old`, and returns what was
  there. If it wasn't `old`, someone else updated it: re-read, recompute,
  retry. Lock-free; works on any map value.

BPF's CAS only works on 32- and 64-bit words, so the state **and** the two
"FIN seen" bits are packed into one `__u32` (`state` low byte, `CT_FIN_ORIG`
`0x100`, `CT_FIN_REPLY` `0x200`). One CAS updates all of it consistently.

CAS needs **BPF ISA v3** (`clang -mcpu=v3`, kernel ≥ 5.12). The default ISA
(v1) only has atomic add; compiling `__sync_val_compare_and_swap` for v1 fails.

### Step 4: stateful enforcement
Policy for inbound TCP on XDP, applied **after** source and port rules:

| Packet | Live conntrack entry? | Verdict |
|---|---|---|
| any | yes | pass, update state |
| SYN without ACK | no | pass, create entry (new connection) |
| anything else | no | **drop**, `ct_invalid++` |

This is what makes the firewall stateful: stray ACKs (ACK scans map firewall
rules), unsolicited SYN-ACKs, and RST/FIN for connections that never existed
are dropped. Packets of known connections are allowed in **any** state —
including CLOSED, so the final ACK after both FINs, or a retransmitted FIN,
still gets through; the short CLOSED timeout then cleans the entry up.

**Strict pickup.** A connection that existed before the firewall was loaded
has no entry, so its next non-SYN packet is dropped. Linux offers a "loose"
mode (`nf_conntrack_tcp_loose`) that adopts mid-stream connections; we don't,
because "any ACK creates a connection" is exactly what an ACK scan exploits.
Consequence: `fw unload` + `fw load` (fresh, empty table) breaks existing TCP
connections through the interface.

The egress (TC) program still never drops; it ignores the verdict.

### Step 4: timeouts and lazy expiry
An entry is dead once idle longer than its state's timeout:

| State | Timeout | Reasoning |
|---|---|---|
| SYN_SENT, SYN_RECV | 30 s | Half-open — what SYN floods create; keep short |
| ESTABLISHED | 3600 s | Idle-but-alive connections (Linux: 5 days) |
| FIN_WAIT | 60 s | Closing handshake in progress |
| CLOSED | 10 s | Absorb last ACK / retransmits, then forget |

**Lazy expiry**: there is no garbage collector. When a packet's lookup finds
an expired entry, it deletes it (`ct_expired++`) and the packet is treated as
having no connection (so a new SYN recreates it; anything else is dropped).
Memory is already bounded by the LRU, so dead entries that nobody touches cost
nothing until evicted. A user-space GC sweeping the table would add a moving
part with no benefit here.

The timeouts are a single function, `ct_timeout_s()`, in `fw_common.h`,
compiled into both the BPF program (enforcement) and `fw` (the `ttl_s` column),
so the two can't disagree.

## Files changed

| File | Change | Why |
|---|---|---|
| `fw_common.h` | `struct ct_key`, `struct ct_entry`, `CT_MAX_ENTRIES`, `STAT_CT_NEW`, `_Static_assert` layout checks | Shared conntrack layouts; build fails if padding appears |
| `xdp_fw.c` | `conntrack` LRU map, `ct_track()` helper, call from the TCP path | Record flows |
| `fw.c` | `conntrack` added to pinned maps; `ct_new` stat name; `fw conntrack` / `fw ct` | Inspect the table |
| `xdp_fw.c` (step 2) | Parsing moved into `parse_ipv4()` + `is_later_fragment()`; new `SEC("tc") tc_egress` | Share parsing; record outgoing packets |
| `fw.c` (step 2) | `tc_attach_egress()` / `tc_detach_egress()`; load attaches both programs (rolls back XDP if TC fails); unload detaches both | Manage the second hook |
| `fw_common.h` (step 3) | `enum ct_state`, `CT_STATE_MASK`, `CT_FIN_*`, `CT_TCP_*`; `ct_entry.state` (`__u32`) replaces 4 pad bytes (size still 40) | Packed state for CAS |
| `xdp_fw.c` (step 3) | `tcp_flags_of()`, `ct_next_state()`, CAS retry loop in `ct_track()`; entries start in `SYN_SENT` | State machine |
| `Makefile` (step 3) | `-mcpu=v3`; `Makefile` added as a prerequisite | CAS instruction; flag changes force a rebuild |
| `fw.c` (step 3) | `state` column in `fw ct` | Show state |
| `fw_common.h` (step 4) | `STAT_CT_INVALID`, `STAT_CT_EXPIRED`; `CT_TIMEOUT_*`; shared `ct_timeout_s()` | Enforcement counters, one timeout table |
| `xdp_fw.c` (step 4) | `ct_track()` returns tracked/untracked; lazy expiry with wrap-around guard; XDP drops untracked TCP | Stateful policy |
| `fw.c` (step 4) | `ct_invalid` / `ct_expired` stat names; `ttl_s` column and `(expired)` marker in `fw ct` | Visibility |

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

### Step 3: state machine code

```c
static __always_inline __u32 ct_next_state(__u32 cur, int dir_orig, __u8 f)
```
A **pure function** of (current packed state, direction, flags). Because it has
no side effects, the CAS loop can call it again after a failed attempt and get
the right answer for the new current state.

```c
#pragma unroll
for (int i = 0; i < 3; i++) {
    __u32 old = *(volatile __u32 *)&e->state;
    __u32 nxt = ct_next_state(old, dir_orig, flags);
    if (nxt == old) break;
    if (__sync_val_compare_and_swap(&e->state, old, nxt) == old) break;
}
```
- `volatile` forces a fresh load from the map each attempt; without it the
  compiler could reuse the first value.
- `nxt == old` → most packets (data in ESTABLISHED) skip the atomic entirely.
- 3 attempts, unrolled: the verifier sees straight-line code. Contention is
  per connection, so failing 3 times in a row is practically impossible; if it
  did, this packet's transition would be dropped (the next packet retries).
- In the compiled code this is `w0 = cmpxchg32_32(r1 + 0x20, w0, w6)`: BPF's
  cmpxchg takes the expected value in, and returns the old value in, `r0`.
  `0x20` = offset 32 of `state` in `ct_entry`.

### Step 4: enforcement and expiry code

```c
__u64 last = e->last_seen_ns;
__u32 st   = *(volatile __u32 *)&e->state;
if (now > last && now - last > ct_timeout_s(st) * 1000000000ULL) {
    bpf_map_delete_elem(&conntrack, &key);
    count(STAT_CT_EXPIRED);
    goto unknown;
}
```
The `now > last` guard is subtle: another CPU may have just stored a
`last_seen_ns` slightly **later** than the `now` this CPU read. Unsigned
`now - last` would then wrap to ~1.8×10¹⁹ and wrongly expire a live
connection. After the delete, `e` is never dereferenced again.

```c
if (!ct_track(IPPROTO_TCP, ip->saddr, tcp->source, ip->daddr, tcp->dest,
              tcp_flags_of(tcp))) {
    count(STAT_CT_INVALID);
    return XDP_DROP;
}
```
`ct_track` returns 1 if the packet belongs to a tracked connection (including
one it just created, or one another CPU created a moment earlier — the
`BPF_NOEXIST` race), 0 otherwise.

```c
static inline __attribute__((always_inline)) __u64 ct_timeout_s(__u32 packed_state)
```
Defined in the shared header. `always_inline` (rather than the BPF-only
`__always_inline` macro) because the header is compiled by both clang-for-BPF
and the host compiler.

## Code walkthrough (continued)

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
| Flags-only TCP state machine (6 states) | Full Linux-style tracking with sequence/window validation | Much simpler; enough for policy and SYN-flood work. Limitation: spoofed in-tuple RST/FIN can change state |
| CAS on a packed 32-bit state | `bpf_spin_lock` | Works on LRU maps, lock-free, cheap when state doesn't change |
| Pure `ct_next_state()` | Update fields in place | Safe to recompute on CAS retry |
| 3 unrolled CAS attempts | Unbounded retry loop | Verifier-friendly; contention is per-connection and tiny |
| Drop TCP with no connection unless it's a new SYN | Pass it (observe only) | The point of a stateful firewall; blocks ACK scans and unsolicited packets |
| Strict pickup | Loose pickup (adopt mid-stream connections) | Loose pickup lets any ACK create state — the hole ACK scans use. Cost: reload breaks existing connections |
| Allow packets of known connections in any state, incl. CLOSED | Drop after CLOSED | Final ACK / retransmitted FIN must get through; short CLOSED timeout cleans up |
| Per-state timeouts, half-open 30 s | One timeout for all | Half-open entries are what floods create; established ones need to live long |
| Lazy expiry on lookup | User-space or timer-based GC | LRU already bounds memory; no extra component |
| `ct_timeout_s()` shared in `fw_common.h` | Separate copies | Kernel enforcement and CLI display can't drift |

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
- Step 3: verifier accepted the CAS loop first time. Results: open connection
  ESTABLISHED (`pkts> 2` SYN+ACK, `pkts< 1` SYN-ACK); finished connection
  CLOSED (both FINs caught); connection to a closed port CLOSED via RST.
- Step 3: checking the object with `llvm-objdump -d` showed **no** `cmpxchg`
  — only `<unknown>` instructions. Not a compiler problem: llvm-objdump
  decodes BPF as ISA v1 by default and can't name v3 atomics.
  `llvm-objdump -d --mcpu=v3` shows `w0 = cmpxchg32_32(r1 + 0x20, w0, w6)`
  six times (3 unrolled attempts × 2 programs).
- Step 3: `fw load` printed `libbpf: Kernel error message: Exclusivity flag on,
  cannot modify`. Cause: `unload` leaves the `clsact` qdisc, so
  `bpf_tc_hook_create` on the next load gets `EEXIST` (accepted by our code)
  and libbpf logs the kernel's extack text anyway. Fix: mute libbpf around
  that call too; non-`EEXIST` errors are still reported by `fw`.
- Step 4: no verifier or load errors, and all five test checks passed first
  time. The one load-time trap is that `STAT_MAX` grew by two counters
  (`ct_invalid`, `ct_expired`), so the old pinned `stats` map no longer
  matches the new definition: `fw unload` must run before `fw load`, or
  libbpf refuses to reuse the pin.

## Known limitations (addressed in later steps)

- ~~XDP sees only ingress~~ — fixed in step 2 by the TC egress program.
- ~~No TCP state~~ — step 3. TCP state is flags-only (no sequence-number /
  window validation).
- ~~Entries never expire~~ — step 4 (lazy, per-state timeouts).
- ~~Strict pickup: reloading the firewall breaks connections already open~~:
  optional loose pickup added in [milestone 5.5](05.5-hardening.md), step 3
  (`fw set pickup loose`); strict remains the default.
- Timeouts are compile-time constants (not configurable at runtime yet).
- UDP isn't tracked: UDP is parsed and filtered by port rules (milestone 2/3),
  but has no conntrack entries.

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

### Step 3: states

```bash
make
sudo ./fw unload veth0     # ct_entry's meaning changed (same size!) -> fresh maps
sudo ./fw load veth0

# a connection we keep open, to see ESTABLISHED
nc -l 9000 &
sudo ip netns exec test sh -c 'sleep 30 | nc 10.0.0.1 9000' &
sleep 1; sudo ./fw ct      # 10.0.0.2:<eph> -> 10.0.0.1:9000  ESTABLISHED

# a connection that finishes, to see CLOSED
sudo ip netns exec test nc -l 9001 &
echo hi | nc -w1 10.0.0.2 9001
sudo ./fw ct               # 10.0.0.1:<eph> -> 10.0.0.2:9001  CLOSED

# a SYN to a closed port: the reply is RST
sudo ip netns exec test sh -c 'nc -w1 10.0.0.1 9999'
sudo ./fw ct               # 10.0.0.2:<eph> -> 10.0.0.1:9999  CLOSED (via RST)
```
Note: libbpf only checks a pinned map's **sizes/type/flags** for
compatibility, not what the bytes mean. `ct_entry` kept its 40-byte size but
gained a `state` field, so reusing old pins would silently mix layouts —
always `fw unload` after changing a shared struct.

### Step 4: enforcement and timeouts (run 2026-11-29: all passed)

Needs `hping3` to craft packets (also used in milestone 8):
```bash
sudo apt install hping3
make
sudo ./fw unload veth0 && sudo ./fw load veth0     # stats grew 2 slots -> fresh maps

# 1. normal connections still work (inbound and outbound)
nc -l 9000 &
sudo ip netns exec test sh -c 'echo hi | nc -w2 10.0.0.1 9000'    # "hi" arrives
sudo ip netns exec test nc -l 9001 &
echo hi | nc -w2 10.0.0.2 9001                                    # "hi" arrives

# 2. stray ACKs (an ACK scan) are dropped
sudo ip netns exec test hping3 -A -c 3 -p 9000 10.0.0.1
sudo ./fw stats              # expected: ct_invalid +3; hping3 gets no replies

# 3. a bare SYN is allowed and creates a half-open entry
sudo ip netns exec test hping3 -S -c 1 -p 9002 10.0.0.1
sudo ./fw ct                 # expected: entry for :9002 (host's RST -> CLOSED, ttl ~10 s)

# 4. timeouts: wait > 10 s and list again
sleep 12; sudo ./fw ct       # expected: the :9002 entry shows "(expired)", negative ttl

# 5. strict pickup: a reload breaks an open connection
nc -l 9003 &
sudo ip netns exec test sh -c '(sleep 5; echo late) | nc 10.0.0.1 9003' &
sleep 1; sudo ./fw unload veth0; sudo ./fw load veth0
sleep 6; sudo ./fw stats     # expected: "late" never printed; ct_invalid increased
```
Clean up the hung client from check 5 afterwards:
`sudo pkill -f 'nc 10.0.0.1 9003'; kill %1`.

What each check proves, and what a failure would point to:

| Check | Proves | If it fails, look at |
|---|---|---|
| 1. normal connections | Handshake is tracked in both directions; legitimate traffic isn't dropped | `ct_invalid` rising → the reply direction isn't recorded: is `tc_egress` attached (`tc filter show dev veth0 egress`)? Is `src_is_lo` / `orig_is_lo` direction logic right? |
| 2. stray ACKs | Enforcement: no entry + not a SYN → drop | Replies arrive → `ct_track` returned 1 for an untracked ACK; check the `unknown:` branch's SYN-without-ACK test |
| 3. bare SYN | New connections are allowed and create an entry | No entry → `BPF_NOEXIST` insert failed, or the port/source rules dropped it first (`dropped` counter) |
| 4. timeouts | `ct_timeout_s()` is applied and displayed consistently | No `(expired)` → `last_seen_ns` keeps being refreshed (traffic still flowing?) or clock mismatch: both sides must use `CLOCK_MONOTONIC` |
| 5. strict pickup | An empty table doesn't adopt mid-stream connections | "late" printed → something created an entry from a non-SYN packet |

The general method for any failure is in
[TROUBLESHOOTING.md](../TROUBLESHOOTING.md) section 3: diff `fw stats`
around a single `hping3 -c 1` packet to see which exit it took.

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

16. **Why does conntrack state need atomic updates?** Ingress (XDP) and egress
    (TC) may update the same entry concurrently on different CPUs; a plain
    read-modify-write can lose a transition.

17. **How does compare-and-swap work, and what happens when it fails?** It
    writes the new value only if the old value is unchanged and returns the
    previous value; on failure you re-read, recompute and retry.

18. **Why pack the FIN bits into the state word?** BPF CAS works on one
    32/64-bit word; packing makes state + FIN bits change atomically together.

19. **What does `-mcpu=v3` enable?** BPF ISA v3, including atomic
    compare-and-exchange (and 32-bit jumps); needs kernel ≥ 5.12.

20. **What can an attacker do against a flags-only state machine?** Spoof an
    RST/FIN with the right 4-tuple to mark a connection CLOSED; sequence-number
    validation would stop blind attempts.

21. **What exactly does the stateful policy drop?** Inbound TCP that matches
    no live connection and isn't a SYN-without-ACK: stray ACKs, unsolicited
    SYN-ACKs, RST/FIN for unknown connections.

22. **Strict vs loose pickup?** Strict drops mid-stream packets of connections
    not in the table; loose adopts them. Loose survives firewall reloads but
    lets an ACK scan create state.

23. **Why is the half-open timeout short?** SYN floods create half-open entries;
    expiring them quickly frees table space for real connections.

24. **What is lazy expiry and why is it enough here?** Expired entries are
    removed when a packet next touches them; the LRU bounds memory, so no GC is
    needed.

25. **Why the `now > last` check before computing idle time?** Another CPU may
    have stored a later timestamp; unsigned subtraction would wrap and expire a
    live connection.
