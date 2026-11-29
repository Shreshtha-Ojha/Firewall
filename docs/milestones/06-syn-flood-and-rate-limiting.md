# Milestone 6: SYN-flood mitigation and rate limiting

**Status:** in progress.
- **Step 1: per-source SYN rate limit (GCRA, lock-free)**: done, tested
  2026-11-29 (`tests/run.sh` section 17; full suite 113/113).
- Step 2: per-source cap on half-open connections: not started.
- Step 3: flood demo and measurements (`hping3 --flood`): not started.

---

## Step 1: per-source SYN rate limit

### Goal
After milestone 5, anyone may open connections as fast as they can send
SYNs. Every SYN without ACK creates a conntrack entry (half-open, 30 s
timeout), and the host's TCP stack allocates a request for it and answers
with a SYN-ACK. A single machine running `hping3 -S --flood` can send
hundreds of thousands per second, which:
- fills the 65,536-entry conntrack table, evicting real connections (LRU);
- fills the host's own SYN backlog, so real clients' SYNs are refused;
- burns CPU on both.

This step limits how fast **each source IP** may open connections. Excess
SYNs are dropped in XDP, before conntrack and before the kernel's TCP stack.
Normal clients (a few connections per second) never notice.

```bash
sudo ./fw set syn-rate 100       # SYNs per second per source (default 100)
sudo ./fw set syn-burst 200      # back-to-back SYNs allowed (default 200)
sudo ./fw set syn-rate off       # disable
sudo ./fw stats | grep syn_limited
```

### Concepts

**SYN flood.** A denial-of-service attack that sends TCP SYNs and never
completes the handshake. Each one makes the receiver keep state for a while
(the half-open connection), so the attacker uses up the receiver's memory and
queues with very little effort. Often the source addresses are *spoofed*
(forged), so replies go nowhere and the attacker can't be blocked by address.

**Rate limiting.** Allow at most *r* events per second, with some tolerance
for short bursts. The classic model is the **token bucket**: a bucket holds
up to *b* tokens and is refilled at *r* tokens per second. Each SYN takes one
token; a SYN that finds the bucket empty is dropped. So a source can send *b*
SYNs at once (a burst), then *r* per second sustained.

**Why per source IP?** A global limit would let one attacker use up everyone's
allowance. Per-source limits isolate sources from each other. The cost: one
map entry per source.

**GCRA (Generic Cell Rate Algorithm).** A token bucket written as a single
number. Instead of storing "tokens left" and "last refill time" (two values
that must change together), GCRA stores the **theoretical arrival time**
(TAT): the time at which this source's bucket would be full again if it sent
nothing more. Define
- `T = 1 s / rate`: the time it takes to earn one token,
- `tau = (burst − 1) × T`: how far ahead of real time a source may run.

For each SYN at time `now`:
```
tat = max(TAT, now)          // bucket can't be fuller than full
if (tat − now > tau)  drop   // source is too far ahead: bucket empty
else                  TAT = tat + T   // allowed; one token's worth of time used
```
Worked example, rate 10/s (T = 100 ms), burst 5 (tau = 400 ms), five SYNs
arriving at the same instant `t`:

| SYN | TAT before | `tat − now` | ≤ 400 ms? | TAT after |
|---|---|---|---|---|
| 1 (new source) | none | — | yes | t + 100 ms |
| 2 | t + 100 | 100 | yes | t + 200 |
| 3 | t + 200 | 200 | yes | t + 300 |
| 4 | t + 300 | 300 | yes | t + 400 |
| 5 | t + 400 | 400 | yes | t + 500 |
| 6 | t + 500 | 500 | **no → drop** | unchanged |

After 500 ms of silence, `TAT ≤ now`, so the bucket is full again.

**Why GCRA here: lock-free.** The XDP program runs on several CPUs at once,
and one source's SYNs may be handled by different CPUs. A two-field token
bucket needs a lock (`bpf_spin_lock`), and spin locks aren't supported in LRU
maps (which we need, see below). GCRA's state is one `__u64`, so a single
**compare-and-swap** updates it atomically: read TAT, compute the new value,
write it only if nobody changed it meanwhile, otherwise retry. Same technique
as the conntrack state machine (milestone 5, step 3).

**Why an LRU map.** With spoofed sources, every SYN may carry a new address.
A plain hash map would fill up and then refuse new sources, and *refusing to
track* would mean either "no limit" or "drop everyone". An LRU map evicts the
least-recently-seen source instead. An evicted source simply starts again
with a full bucket.

**What this does NOT stop.** A flood where every SYN has a different spoofed
source gets one full bucket per address, so it isn't limited at all. That's
what step 2 (half-open cap) and later SYN cookies / global limits address.
Per-source limits stop the common single-source or few-source floods and
"one client opening connections in a tight loop".

### Files changed

| File | Change | Why |
|---|---|---|
| `fw_common.h` | `STAT_SYN_LIMITED`; `CFG_SYN_RATE`, `CFG_SYN_BURST`; `CFG_OFF`; defaults and maximums; `SYN_RATE_ENTRIES` | Counter, settings, shared constants |
| `xdp_fw.c` | `syn_rate` LRU map (source IP → TAT); `syn_limited()` (GCRA with CAS); check on SYN-without-ACK after port rules, before conntrack; `DBG` line for limited SYNs | The limiter |
| `fw.c` | `syn_rate` pinned; numeric settings in the settings table (`syn-rate`, `syn-burst`: number, `default`, `off`); `parse_setting()` / `fmt_setting()`; `syn_limited` stat name | Control and display |
| `tests/run.sh` | Section 17; `<=` in `expect`; section 1 checks the new pin and defaults; section 16 expects 3 trace calls | Regression test |

### Code walkthrough

```c
__u32 rate = cfg_get(CFG_SYN_RATE);
if (rate == CFG_OFF) return 0;
if (rate == 0)       rate = SYN_RATE_DEFAULT;
```
The "0 = safe default" rule from milestone 5.5, extended to numbers: a fresh
config map reads as 0, which means "use the built-in limit", so the firewall
is protected without any setup. `CFG_OFF` (`0xFFFFFFFF`) is the explicit
"no limit".

```c
__u64 T   = 1000000000ULL / rate;
__u64 tau = (__u64)(burst - 1) * T;
```
- 64-bit unsigned division by a register is allowed in BPF. `fw` only stores
  1..1,000,000, and 0 was replaced by the default above, so `rate` is never 0.
  (A BPF division by zero wouldn't crash anyway: it yields 0.)
- Cast before multiplying: `burst - 1` is 32-bit; `(burst-1) * T` must be
  computed in 64 bits or it could overflow.
- At rate 1,000,000, `T` = 1000 ns. Integer division rounds `T` down, so the
  real rate can be slightly higher than asked (at most a 0.1% error at this
  extreme; exact for divisors of 10⁹ such as 10, 100, 1000).

```c
__u64 *tatp = bpf_map_lookup_elem(&syn_rate, &saddr);
if (!tatp) {
    __u64 tat = now + T;
    bpf_map_update_elem(&syn_rate, &saddr, &tat, BPF_NOEXIST);
    return 0;
}
```
A new source is allowed and starts with one token used. `BPF_NOEXIST`: if
another CPU inserted this source a moment ago, keep its value. (Both SYNs
pass, so a brand-new source can get one extra SYN in a race, which is
harmless.)

```c
#pragma unroll
for (int i = 0; i < 3; i++) {
    __u64 old = *(volatile __u64 *)tatp;
    __u64 tat = old > now ? old : now;
    if (tat - now > tau)
        return 1;
    if (__sync_val_compare_and_swap(tatp, old, tat + T) == old)
        return 0;
}
return 1;
```
- `volatile`: force a fresh load from the map value on each attempt.
- `tat - now` can't underflow: `tat >= now` by construction.
- The CAS is a 64-bit `cmpxchg` (BPF ISA v3, `-mcpu=v3`, same as milestone 5).
- A dropped SYN doesn't change TAT: being over the limit doesn't push your
  next allowed time further out. A source that keeps flooding stays limited
  to the configured rate; it isn't punished further, and it isn't helped.
- After 3 lost races, drop. Losing a CAS means another CPU took a token for
  the *same source* at the same instant, which only happens under a flood.
  (Fail closed.)

In the XDP TCP path:
```c
__u8 flags = tcp_flags_of(tcp);
if ((flags & CT_TCP_SYN) && !(flags & CT_TCP_ACK) &&
    syn_limited(ip->saddr, bpf_ktime_get_ns())) {
    count(STAT_SYN_LIMITED);
    return XDP_DROP;
}
```
- Only SYN-without-ACK, i.e. connection attempts. SYN-ACKs are replies to
  *our* SYNs; limiting them would break outbound connections.
- Order: source rules → port rules → **SYN limit** → conntrack. After the
  rules, because a SYN that a rule drops anyway shouldn't use a token. Before
  conntrack, so limited SYNs never create half-open entries.
- `&&` short-circuits: packets that aren't SYNs never call `syn_limited()`,
  so established traffic pays nothing.
- Ingress (XDP) only. The host's own outgoing SYNs (TC egress) aren't
  limited.

In `fw.c`, the settings table now has numeric rows:
```c
{ "syn-rate", CFG_SYN_RATE, .numeric = 1, .def = SYN_RATE_DEFAULT,
  .max = SYN_RATE_MAX, .allow_off = 1, .unit = " SYN/s per source" },
```
`parse_setting()` accepts a number in 1..max, `default` (stored as 0), or
`off` (stored as `CFG_OFF`, only where `allow_off`). `0` itself is rejected:
it would read as "default", which is surprising if you meant "zero". Use `off`
or a rule instead. `syn-burst off` is rejected because a bucket must hold at
least one token.

### Design decisions

| Decision | Alternative | Why |
|---|---|---|
| GCRA, one `__u64` per source, CAS | Token bucket (tokens + timestamp) with `bpf_spin_lock` | Spin locks aren't supported in LRU maps; one word = one atomic update |
| Per-source limit | One global SYN limit | Global lets one attacker starve everyone; per-source isolates |
| LRU hash for the limiter | Plain hash | Spoofed floods would fill a plain hash; LRU evicts |
| Limit only SYN without ACK, only on ingress | All TCP; or both directions | Connection attempts are what floods abuse; SYN-ACKs answer our own SYNs |
| Check after rules, before conntrack | Before rules | Rule-dropped SYNs shouldn't use tokens; limited SYNs mustn't create state |
| Default on: 100 SYN/s, burst 200 | Off by default | Zero-means-default keeps it on without setup; 100/s per address is far above normal client behaviour |
| Dropped SYNs don't advance TAT | Penalise (advance TAT on drops too) | Keeps the behaviour exactly "rate r", easy to reason about and test |
| `0` rejected in `fw set` | `0` = block all SYNs | Avoids confusion with stored 0 = default; blocking is what rules are for |
| Drop after 3 lost CAS races | Allow | Contention on one source's entry means a flood from it |

Known trade-off: **NAT.** Many users behind one public address (an office,
a mobile carrier) share one bucket. 100 SYN/s is plenty for one host but may
be tight for a large NAT. Raise `syn-rate`, or add a source rule `pass`. (Note
that a source `pass` rule doesn't skip the limiter: rules only decide drop vs
continue. Exempting sources would be an extension.)

### Problems hit
- None during the build. Verifier accepted the 64-bit division and the
  64-bit CAS first time.
- Build warning `missing initializer for field 'numeric'` (`-Wextra`) after
  adding numeric fields to `struct setting`: the two word-setting rows used
  positional initialisers that stopped before the new fields. The values were
  correctly zero anyway (C zero-fills the rest), but the warning is right that
  positional initialisers are fragile. Fix: designated initialisers
  (`.words = ..., .note = ...`) for every row.
- **First `tests/run.sh` run: 112/113.** Section 17, `syn-rate off` step:
  `ct_new +17 (want = 20)`, with `tcp +20`, `syn_limited +0` and no
  `ct_invalid`. Reading the deltas: all 20 SYNs arrived, none were limited
  or dropped, but 3 created no entry, so they **matched existing entries**.
  A SYN on an existing (here CLOSED) entry just restarts it as SYN_SENT
  without counting `ct_new`. The 3-SYN refill run moments earlier had created
  exactly 3 entries: hping3 had chosen the **same base source port** for both
  runs (it picks one per run and increments it per packet; runs started close
  together can repeat it), so the 4-tuples collided.
  Not a firewall bug: conntrack did exactly what it should for a reused
  4-tuple. Fix in the test: every hping3 call gets an explicit, distinct
  source-port base (`-s 41000`, `-s 43000`, ...), documented next to the
  `hp()` helper. Sections 5, 8 and 15 had the same latent flakiness and got
  fixed ports too.
  Lesson: in a counter-delta test, *every* input that affects the map key
  (here the source port) must be controlled by the test.
- Second run, after the fix: **113/113 passed** (26 s).

### How to test it (run 2026-11-29: 113/113 passed)

Automated: `sudo tests/run.sh`, section 17:
- rate 10/s, burst 5; 20 SYNs from 10.0.0.2 in ~20 ms → 5 (or 6) allowed
  (`ct_new`), the rest `syn_limited`;
- one SYN from another (spoofed) source 10.0.0.3 → allowed: separate bucket;
- after 0.6 s, 3 more SYNs from 10.0.0.2 → all allowed (bucket refilled);
- `syn-rate off` → 20 SYNs, none limited;
- invalid values (`syn-rate 0`, `syn-rate 2000000`, `syn-burst off`) → exit 2.

By hand:
```bash
sudo ./fw load veth0
sudo ./fw set syn-rate 10; sudo ./fw set syn-burst 5
sudo ./fw list | tail -4
sudo ip netns exec test hping3 -S -c 20 -i u1000 -p 9002 10.0.0.1
sudo ./fw stats | grep -E 'ct_new|syn_limited'     # ct_new 5, syn_limited 15
sudo bpftool map dump pinned /sys/fs/bpf/xdp_fw/syn_rate
# key 33554442 (= 0x0200000a: bytes 0a 00 00 02 = 10.0.0.2, network order
# read as a little-endian u32), value = TAT in ns
```

### Viva / interview questions

1. **What is a SYN flood and why is it cheap for the attacker?** Sending SYNs
   without completing handshakes; each makes the target hold half-open state,
   while the attacker keeps nothing.

2. **Explain the token bucket.** Up to *b* tokens, refilled at *r*/s; each
   event takes one; empty bucket = drop. Allows bursts of *b*, sustained
   rate *r*.

3. **What is GCRA and how does it relate to the token bucket?** The same
   policy, stored as one timestamp (theoretical arrival time) instead of a
   token count plus a refill time.

4. **Why does a single-word state matter in BPF?** One compare-and-swap can
   update it atomically from any CPU; no lock is needed, and spin locks
   aren't available in LRU maps.

5. **Walk through rate 10, burst 5 with 6 simultaneous SYNs.** TAT advances
   100 ms per SYN; the 6th finds `tat − now` = 500 ms > tau = 400 ms → drop.

6. **Why an LRU map for per-source state?** Spoofed floods create unlimited
   new keys; LRU evicts old ones instead of failing inserts.

7. **Why limit before conntrack but after the port rules?** Limited SYNs must
   not create state; SYNs a rule drops anyway shouldn't use tokens.

8. **Why not rate-limit SYN-ACKs?** They're replies to our own connection
   attempts; limiting them would break outbound connections.

9. **What attack does a per-source limit not stop?** Floods with a different
   spoofed source per packet: each address gets a fresh bucket.

10. **What's the practical risk of per-source limits?** NAT: many legitimate
    users share one address and therefore one bucket.

11. **Why is `(__u64)(burst - 1) * T` cast before multiplying?** To compute
    in 64 bits; a 32-bit product could overflow.
