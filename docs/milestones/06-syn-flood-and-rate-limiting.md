# Milestone 6: SYN-flood mitigation and rate limiting

**Status:** done (2026-12-01).
- **Step 1: per-source SYN rate limit (GCRA, lock-free)**: done, tested
  2026-11-29 (`tests/run.sh` section 17; full suite 113/113).
- **Step 2: per-source cap on half-open connections**: done, tested
  (bug found later, fixed 2026-12-01 in milestone 8: the cap didn't cover
  entries created while it was off; see
  [milestone 8, step 2](08-attack-demo.md#step-2-first-run-and-the-bug-it-found)),
  2026-11-29 (`tests/run.sh` section 18; first run 132/133 because of a
  wrong test assumption, fixed; rerun 133/133).
- **Step 3: flood demo and measurements (`hping3 --flood`)**: done
  2026-12-01 (`demo/syn_flood.sh`; raw results in
  [`docs/results/m6-syn-flood-2026-12-01.txt`](../results/m6-syn-flood-2026-12-01.txt)).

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

---

## Step 2: per-source cap on half-open connections

### Goal
Step 1 limits how **fast** a source may open connections. A patient attacker
can stay under that rate and still build up a large number of half-open
connections over time: at 100 SYN/s with a 30 s half-open timeout, one
source can hold ~3,000 half-open entries. This step limits how **many**
half-open connections each source may hold at once.

```bash
sudo ./fw set halfopen-max 256     # per source IP (default 256; off = no cap)
sudo ./fw stats | grep halfopen_limited
```
A SYN from a source that already holds `halfopen-max` half-open connections
is dropped (`halfopen_limited`). As soon as one of them completes its
handshake, is reset, or expires, the source gets that slot back.

### Concepts

**Half-open, precisely.** For this firewall a connection is half-open while
its conntrack entry is in `SYN_SENT` (SYN seen) or `SYN_RECV` (SYN-ACK seen,
final ACK not yet). It stops being half-open when it becomes `ESTABLISHED`,
or `CLOSED` (RST), or when the entry is deleted.

**Counting a quantity that goes down as well as up.** A rate limiter only
counts events. A cap on "currently open" needs a counter that is
**incremented** when a half-open entry appears and **decremented** when it
disappears, and every decrement must match exactly one increment.
Otherwise the counter drifts: too high and a source is blocked for nothing,
too low and the cap stops working. Three things make this hard here:

1. **Concurrency.** XDP and TC on different CPUs may process packets of the
   same connection at the same moment (for example the client's final ACK and
   the host's first data packet). Both see "this entry just left half-open".
   Only one may decrement.
2. **Lazy expiry.** Entries are deleted by whichever CPU next touches an
   expired one; two CPUs can try at once.
3. **LRU eviction is silent.** When the conntrack table is full, the kernel
   evicts the least-recently-used entry with **no callback** to the program.
   An evicted half-open entry's increment is never undone: a **leak**.

**Solution part 1: the "counted" bit inside the state word.** A half-open
entry that was counted gets a flag, `CT_HO_COUNTED` (`0x0400`), in its packed
`state`. That word is only ever changed by compare-and-swap (milestone 5,
step 3). The CAS that moves the state out of half-open also clears the bit.
A CAS succeeds for exactly one CPU, so exactly one CPU sees
"old had the bit, new doesn't" and decrements. The flag and the state can't
disagree, because they change in the same atomic operation.

The bit also handles port reuse: when a fresh SYN reopens a `CLOSED` entry
(back to `SYN_SENT`), it is **not** counted (no bit), so nothing can
decrement it later. (It could be counted; leaving it out keeps the
invariant "bit set ⇔ one reserved slot" trivially true.)

**Solution part 2: release on delete only if *your* delete worked.** On lazy
expiry, `bpf_map_delete_elem` succeeds for one CPU and returns `-ENOENT` for
any other. Only the successful one decrements.

**Solution part 3: self-healing for leaks.** Eviction leaks can't be
prevented, so they're made harmless. The per-source value packs the count
**and the time of the last successful reservation** into one `u64`:
```
 63            32 31             0
+----------------+----------------+
| last reserve   |   count        |
| (units ~1.07s) |                |
+----------------+----------------+
```
If a source hasn't reserved a slot for more than ~32 s (longer than the 30 s
half-open timeout), every entry it was counted for has expired or been
evicted, so its count is treated as 0. A leak can therefore never block a
source for longer than ~32 s after it stops trying.

**The trade-off of the reset.** It isn't exact. A `SYN_RECV` entry can stay
alive longer than 30 s if the host keeps retransmitting its SYN-ACK (each
retransmission refreshes `last_seen`). If the source then goes quiet for 32 s,
its count resets while such an entry still exists, and the later release
would push the count below the true value (it's clamped at 0). The error
always goes towards **allowing** a few extra half-open connections, never
towards blocking a legitimate source, and only after the source paused.

**Why only inbound SYNs count.** The cap protects the host from remote
initiators. Connections the host itself opens (SYN seen by TC egress) are
never counted, so a busy client on this host can't hit its own cap.

**Time without division.** `now >> 30` turns nanoseconds into units of
2³⁰ ns ≈ 1.074 s with a shift (cheap) instead of a division. 32 bits of such
units last ~146 years before wrapping, and the code compares with a
*signed* difference, which is correct across a wrap anyway.

### Files changed

| File | Change | Why |
|---|---|---|
| `fw_common.h` | `STAT_HALFOPEN_LIMITED`; `CFG_HALFOPEN_MAX`; `HALFOPEN_*` constants; `HO_COUNT/HO_UNITS/HO_PACK` packing macros, `HO_UNIT_SHIFT`, `HO_RESET_UNITS`; `CT_HO_COUNTED` state bit | Counter, setting, shared layout |
| `xdp_fw.c` | `halfopen` LRU map; `ho_reserve()` / `ho_release()` (CAS on the packed u64); `ct_is_halfopen()`; `ct_track()` gains an `ingress` argument and returns `enum ct_verdict` (`CT_UNTRACKED`, `CT_TRACKED`, `CT_HALFOPEN_FULL`); counted bit carried/cleared in the state CAS loop; release on transition, on successful expiry delete, and on a lost insert race; XDP drops `CT_HALFOPEN_FULL` | The cap |
| `xdp_fw.c` (behaviour change) | `ct_expired` is now counted only when this CPU's delete succeeded | Same "exactly once" rule as the release |
| `fw.c` | `halfopen` pinned; `halfopen-max` setting row; `halfopen_limited` stat name; wider stats/settings columns | Control and display |
| `tests/run.sh` | Section 18; section 1 checks the new pin and default; section 16 counts the compiler's trace calls instead of hard-coding them | Regression test |

### Code walkthrough

```c
if ((flags & CT_TCP_SYN) && !(flags & CT_TCP_ACK)) {
    state = CT_SYN_SENT;
    if (ingress) {
        int r = ho_reserve(saddr, now);
        if (r == HO_FULL)     return CT_HALFOPEN_FULL;
        if (r == HO_RESERVED) state |= CT_HO_COUNTED;
    }
}
...
if (!bpf_map_update_elem(&conntrack, &key, &new_e, BPF_NOEXIST))
    count(stat);
else if (state & CT_HO_COUNTED)
    ho_release(saddr);
```
Reserve first, then insert. Reserve-then-insert makes the cap check and the
increment one atomic step (inside `ho_reserve`'s CAS), so two CPUs can't both
see "4 of 5 used" and both create a fifth. If the insert then fails because
another CPU created the same flow first, our slot wasn't used and is given
back.

```c
for (int i = 0; i < 3; i++) {
    __u64 old = *(volatile __u64 *)vp;
    __u32 n   = HO_COUNT(old);
    if ((__s32)(units - HO_UNITS(old)) > HO_RESET_UNITS)
        n = 0;
    if (n >= max)
        return HO_FULL;
    if (__sync_val_compare_and_swap(vp, old, HO_PACK(units, n + 1)) == old)
        return HO_RESERVED;
}
return HO_FULL;
```
- The **signed** difference matters: another CPU may already have stored a
  unit one step *newer* than ours. As unsigned, `units − newer` = `−1` =
  4,294,967,295 > 30 and the count would be wrongly reset (caught while
  writing this, before the first test run; same class of bug as the
  `now > last` guard in conntrack expiry).
- A full source doesn't update the timestamp, so it isn't kept "fresh" by
  its own rejected SYNs: after ~32 s it gets a new allowance. Its old entries
  have expired by then anyway (30 s).

```c
__u32 nxt = ct_next_state(old, dir_orig, flags);
if ((old & CT_HO_COUNTED) && ct_is_halfopen(nxt))
    nxt |= CT_HO_COUNTED;
if (nxt == old) break;
if (__sync_val_compare_and_swap(&e->state, old, nxt) == old) {
    if ((old & CT_HO_COUNTED) && !(nxt & CT_HO_COUNTED))
        ho_release(initiator);
    break;
}
```
`ct_next_state()` stays a pure function of TCP state and knows nothing about
accounting. The loop carries the bit while the new state is still half-open
(`SYN_SENT → SYN_RECV`) and drops it otherwise. The release happens only in
the branch where **our** CAS won.

```c
__u32 initiator = e->orig_is_lo ? key.addr_lo : key.addr_hi;
...
if (!bpf_map_delete_elem(&conntrack, &key)) {
    count(STAT_CT_EXPIRED);
    if (st & CT_HO_COUNTED)
        ho_release(initiator);
}
```
The counter is keyed by the **initiator** (the remote source that sent the
SYN), recovered from the normalised key with `orig_is_lo`. It's read
before the delete: after a delete, the memory behind `e` may be reused.

### Design decisions

| Decision | Alternative | Why |
|---|---|---|
| Counted bit in the CAS-updated state word | Separate `counted` byte in `ct_entry` | A separate byte can't be cleared atomically together with the state change: two CPUs could both release |
| Reserve, then insert, release on insert failure | Insert, then increment | Check + increment must be one atomic step, or the cap can be overshot under concurrency |
| Self-reset after ~32 s without reservations | Exact accounting only; user-space GC | LRU eviction has no hook, so leaks are unavoidable; the reset bounds their effect with no extra component |
| Only ingress SYNs counted | Count every half-open entry | The cap protects against remote initiators; the host's own connections shouldn't be limited |
| Reopened CLOSED entries (port reuse) not counted | Count them too | Keeps "bit ⇔ one reserved slot" simple; reuse is rare |
| Default 256 per source | Lower (e.g. 32) | Browsers/NATs open bursts of connections; 256 concurrent handshakes from one address is already abnormal |
| Cap check after the SYN rate limit | Before | Rate-limited SYNs never reach conntrack, so they never use a slot |
| `ct_expired` only on a successful delete | Count every attempt | The counter now means "entries actually removed"; matches the release rule |

### Problems hit
- While writing `ho_reserve()`: the first version compared the time units
  **unsigned**. A concurrent CPU storing a newer unit would have made the
  difference wrap to ~4·10⁹ and reset a live count. Caught in review before
  testing; changed to a signed difference.
- **First test run: 132/133.** All of section 18 passed. Section 16 failed:
  `--debug: 4 trace calls`. The object file had only **3** calls to
  `bpf_trace_vprintk` (helper 177, `call 0xb1` in
  `llvm-objdump -d --mcpu=v3 --section=xdp xdp_fw.o`). Dumping `.rodata`
  showed four format strings, and the call sites loaded `r1` with offsets
  `0x6b` (`tcp ...`), `0x44` (`ct_invalid ...`) and `0x20`
  (`halfopen_limited ...`). The `syn_limited` path (string at `0x1`) jumps
  into the **same** call. Cause: clang's **tail merging**. Both drop paths
  end with the same instructions (same four packet fields, trace call,
  `return XDP_DROP`), so the optimiser emits that tail once and only the
  format pointer differs. Both messages still print correctly.
  The test's assumption "one call per `DBG()` site" was wrong. Fix: the
  test now asks the object file how many calls the compiler emitted and
  checks that the loaded program with `--debug` has exactly that many (and
  0 without). That's the property we actually care about: the verifier keeps
  all tracing code when on and removes all of it when off.
- Second run, after the fix: **133/133 passed**.

### How to test it (run 2026-11-29: 133/133 passed)
Automated: `sudo tests/run.sh`, section 18:
- cap 5; 10 SYNs from spoofed 10.0.0.4 (the host's RST can't be delivered:
  nobody answers ARP for .4, so the reply never reaches TC and the entries
  stay `SYN_SENT`) → `ct_new +5`, `halfopen_limited +5`, 5 `SYN_SENT`
  entries in `fw ct`;
- one SYN from spoofed 10.0.0.5 → allowed (own counter);
- cap 1; 3 SYNs from real 10.0.0.2 to a closed port, 100 ms apart → all 3
  allowed: each host RST closes the entry and **releases** its slot;
- cap 1; 3 real `nc` connections in a row → all deliver data: each completed
  handshake **releases** its slot;
- `halfopen-max off` → 10 spoofed SYNs all allowed; `halfopen-max 0` → exit 2.

By hand, the self-reset (slow, ~35 s):
```bash
sudo ./fw load veth0 && sudo ./fw set halfopen-max 2
sudo ip netns exec test hping3 -S -c 3 -a 10.0.0.4 -s 46000 -p 9002 10.0.0.1
sudo ./fw stats | grep halfopen_limited      # 1
sleep 35                                     # > half-open timeout and reset window
sudo ip netns exec test hping3 -S -c 2 -a 10.0.0.4 -s 46100 -p 9002 10.0.0.1
sudo ./fw stats | grep -E 'ct_new|halfopen'  # 2 more created: count reset
```

### Viva / interview questions

1. **Why isn't a rate limit enough against SYN floods?** A source under the
   rate still accumulates half-open connections over the timeout window
   (rate × timeout); a cap bounds the total.

2. **What makes a counter of "currently open" things hard in BPF?**
   Decrements must match increments exactly, under concurrency, with lazy
   deletion and silent LRU eviction.

3. **How do you guarantee exactly one decrement per counted connection?**
   Put a "counted" bit in the same word as the state; only the CPU whose CAS
   clears it decrements.

4. **Why reserve the slot before inserting the conntrack entry?** So that
   checking the cap and incrementing are one atomic operation; otherwise
   concurrent SYNs can overshoot the cap.

5. **What happens when an LRU map evicts a counted entry?** Nothing is told;
   the count leaks. The self-reset after ~32 s of no reservations bounds it.

6. **In which direction does the self-reset err, and why is that
   acceptable?** Towards allowing (undercounting), and only after the source
   paused longer than the half-open timeout.

7. **Why compare the time units with a signed difference?** Another CPU may
   store a newer value; unsigned subtraction would wrap and wrongly reset.

8. **Why are connections opened by the host not counted?** The cap protects
   against remote initiators; outbound connections are the host's own.

9. **How can you test half-open behaviour on a veth pair, where the peer's
   kernel would RST unexpected SYN-ACKs?** Spoof a source address nobody
   answers ARP for: the host's replies never leave, so entries stay
   half-open.

10. **The test expected 4 trace calls but found 3. What happened?** Clang
    merged two identical code tails into one call (tail merging); the
    format-string pointer differs per path. Tests should check properties
    (all trace code kept/removed), not compiler output shapes.


---

## Step 3: flood demo and measurements

### Goal

Steps 1 and 2 were tested with a few dozen hand-sent SYNs. This step answers
the question that actually matters: **during a real flood (millions of SYNs),
can a legitimate client still connect?** We measure it with and without the
firewall, and with Linux's own defence (SYN cookies) on and off, so we can
say exactly what each layer contributes, and where per-source limits stop
helping.

### Concepts

**The SYN queue (a.k.a. request queue).** When a listening socket receives a
SYN, the kernel creates a small *request socket* (state `SYN_RECV`), replies
with a SYN-ACK, and waits for the final ACK. Until that ACK arrives the
connection is *half-open* and occupies a slot in the listener's SYN queue.
Its size is bounded by the `listen(backlog)` argument (itself capped by
`net.core.somaxconn`). If no ACK comes, the kernel retransmits the SYN-ACK
(`net.ipv4.tcp_synack_retries` = 5 times, at 1, 2, 4, 8, 16 s), so one
spoofed SYN can hold a slot for about a minute.

**SYN flood.** The attacker sends SYNs from forged (spoofed) source
addresses. Nobody ever sends the final ACK, so the queue fills with
half-open connections, and a real client's SYN finds no room.

**What Linux does when the queue is (nearly) full** (`tcp_conn_request()`
in `net/ipv4/tcp_input.c`):

- **SYN cookies on** (`net.ipv4.tcp_syncookies=1`, the default): when the
  queue is full, the kernel stops storing state. It encodes the connection's
  details into the sequence number of the SYN-ACK (the "cookie"), and
  rebuilds the connection from the client's ACK. A flood can't fill what
  isn't stored. The costs: the server still does work for every flood SYN
  (one SYN-ACK each), and some TCP options are lost or squeezed.
- **SYN cookies off:** once the queue is ¾ of `net.ipv4.tcp_max_syn_backlog`
  full (512 × ¾ = 384 here), SYNs from **unproven** peers are dropped. A peer
  is "proven" if the kernel has cached TCP metrics (an RTT measurement) for
  it from an earlier connection. When the queue is completely full, every
  SYN is dropped.
- **Queue pruning:** when the queue is more than half the backlog, the
  kernel retransmits SYN-ACKs for old requests fewer times, so they're
  thrown out sooner (after ~7 s instead of ~63 s).

**Backscatter.** The victim's SYN-ACKs go to the spoofed addresses, i.e. to
innocent third parties. A lab demo must not do this to real hosts.

**Why an XDP firewall helps.** XDP drops a flood packet before the kernel
allocates anything for it: no request socket, no SYN-ACK, no queue slot. The
per-source limits from steps 1 and 2 decide *which* SYNs to drop.

### Files changed

| File | Change |
|---|---|
| `demo/syn_flood.sh` (new) | Runs the three scenarios, collects all counters, prints a table and a per-second timeline of the SYN queue |
| `demo/tcp_server.py` (new) | Listener on 10.0.0.1:9000 with a configurable backlog; accepts and closes |
| `demo/legit_client.py` (new) | The "real user": connects every 0.2 s (3 s timeout), prints success count and median / p95 connect time |
| `fw.c` | `fw load` checks that `/sys/fs/bpf` is bpffs and mounts it if not (`ensure_bpffs()`) |
| `docs/results/m6-syn-flood-2026-12-01.txt` (new) | Raw output of the final runs |

### Code walkthrough

**The scenarios.** Each scenario is one call of `run_scenario NAME FW NSRC`:

| Scenario | Firewall | Attacker sources |
|---|---|---|
| `no-fw` | unloaded | 1 (10.0.0.100) |
| `fw` | loaded, defaults (100 SYN/s, burst 200, half-open cap 256) | 1 |
| `fw-multi` | loaded, defaults | 8 (10.0.0.100 to .107) |

Each attacker is `hping3 -S --flood -a 10.0.0.10X -p 9000 10.0.0.1`: SYNs
as fast as possible, spoofed source, source port incremented per packet so
every SYN is a new connection. It runs under `timeout -s INT`, because
hping3 prints its "N packets transmitted" summary on SIGINT.

**Timeline of one scenario:**

```
t=-0.5  start a fresh listener; wait until no SYN_RECV entries remain
t=0     snapshot counters; start the queue sampler and the attacker(s)
t=1     start the legit client (runs DUR-2 s, so it is inside the flood)
t=DUR   attackers stop; snapshot counters; stop listener and sampler
```

**Measurements and where they come from:**

| Column | Source |
|---|---|
| `sent` | hping3's own statistics |
| `fw_seen`, `syn_lim`, `ho_lim` | `fw stats` deltas: `tcp`, `syn_limited`, `halfopen_limited` |
| `synrecv` + timeline | `ss -Hnt state syn-recv 'sport = :9000' \| wc -l`, every 0.1 s |
| `cookies` | `nstat` `TcpExtSyncookiesSent` delta |
| `kdrops` | `nstat` `TcpExtListenDrops` delta: every SYN the listener dropped |
| `legit ok`, `med_ms`, `p95_ms` | `legit_client.py` |
| `softirq` | `/proc/stat` softirq jiffies delta ÷ (wall time × `CLK_TCK`), as % of one CPU |

**Isolation between scenarios** (each line here fixed a wrong measurement,
see *Problems hit*):

```bash
python3 demo/tcp_server.py ... &        # fresh listener per scenario
for ((i = 0; i < 50; i++)); do          # old half-open entries outlive the
    [[ -z $(ss -Hnt state syn-recv "sport = :$PORT") ]] && break   # old
    sleep 0.2                           # listener by up to ~1 s
done
```

```bash
sysctl -qw net.ipv4.tcp_no_metrics_save=1     # legit client stays "unproven"
ip neigh replace 10.0.0.100 lladdr 02:00:00:00:00:64 dev veth0 nud permanent
```

All three changes (both sysctls and the ARP entries) are undone by the
`EXIT` trap, also on Ctrl-C.

**`ensure_bpffs()` in `fw.c`:**

```c
struct statfs st;
if (statfs("/sys/fs/bpf", &st) == 0 && st.f_type == BPF_FS_MAGIC)
    return 0;                                     // already bpffs
if (mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL))  // = mount -t bpf bpf /sys/fs/bpf
    ...
```

`statfs()` reports which filesystem a path is on; `BPF_FS_MAGIC`
(`<linux/magic.h>`) identifies bpffs. Without the mount, `/sys/fs/bpf` is just
an empty, read-only sysfs directory, and pinning fails with a misleading
"No such file or directory".

### Results (2026-12-01, WSL2, generic XDP)

Full output: [`docs/results/m6-syn-flood-2026-12-01.txt`](../results/m6-syn-flood-2026-12-01.txt).

**SYN cookies OFF** (shows what the firewall alone does):

| Scenario | SYNs sent | Dropped in XDP | Peak half-open | Kernel SYN drops | Legit connects |
|---|---:|---:|---:|---:|---:|
| no-fw | 3.48 M | – | 385 | 3.46 M | **0 / 2** |
| fw | 4.38 M | 4.38 M (rate) + 734 (cap) | **256** | 0 | **30 / 30**, 0.2 ms |
| fw-multi (8 src) | 16.5 M | 16.5 M + 5884 | 385 | 1682 | **0 / 2** |

**SYN cookies ON** (the Linux default):

| Scenario | SYNs sent | Dropped in XDP | Peak half-open | Cookies sent | Legit connects | softirq |
|---|---:|---:|---:|---:|---:|---:|
| no-fw | 2.79 M | – | 1025 | 2.75 M | 30 / 30 | 71 % |
| fw | 4.36 M | 4.36 M + 737 | 256 | 0 | 30 / 30 | 60 % |
| fw-multi (8 src) | 16.4 M | 16.4 M + 5888 | 1026 | 1063 | 30 / 30 | 172 % |

("0 / 2" means the client was stuck: each attempt used its full 3 s timeout,
so only 2 fitted in the 6 s window.)

**What the numbers say:**

1. **Without any defence, a single spoofing host denies service.** With
   cookies off, the queue sits at the ¾ mark (385) and the kernel drops
   3.46 M SYNs, the legit ones included: 0 successful connects.
2. **With the firewall, the same flood is harmless.** The rate limit drops
   99.97 % of the flood in XDP; of the ~1000 SYNs it lets through (burst 200
   + 100/s × 8 s), the half-open cap admits exactly 256 (`synrecv` is flat at
   256) and drops the rest (`ho_lim` ≈ 1000 − 256). 256 < 384, so the kernel
   never starts dropping, and the legit client sees normal 0.2 ms connects.
3. **Per-source limits don't stop many sources.** With 8 sources the
   attacker gets 8 × 256 = 2048 half-open slots, more than the kernel's
   384. Legit connects fail again. Spoofing more sources is free for an
   attacker, so this is the important limit of this design.
4. **SYN cookies cover that gap.** With cookies on, all scenarios keep 30/30.
   The firewall and cookies are layers, not alternatives: the firewall
   removes 99.9 %+ of the flood cheaply, and cookies handle what gets past
   it.
5. **Dropping in XDP is cheaper per packet than letting the kernel answer.**
   softirq CPU per million flood packets: no-fw 16.9 % and 25.4 %, fw 8.9 %
   and 13.8 % (cookies off / on), so about **1.8–1.9× cheaper**, and the
   attacker managed 1.3–1.6× more packets in the same time. An earlier run
   gave ~2.6×. These figures are noisy and come from *generic* XDP, which
   runs after the kernel has already allocated an `sk_buff`. Native XDP
   should widen the gap a lot (measured in milestone 9).
6. **The firewall's view and the kernel's view agree.** `fw_seen` ≈ `sent`
   (+ ~120 legit packets); the only SYNs reaching the stack are the ones the
   limits allowed.

### Design decisions

- **Spoofed sources on the local subnet, with fake permanent ARP entries,
  instead of `hping3 --rand-source`.** Random sources would make the host
  send SYN-ACKs to random real internet addresses (backscatter) through the
  WSL uplink. Local unused addresses keep everything on the machine. The
  fake ARP entries make the SYN-ACKs actually leave on veth0, to be
  discarded on the far side (wrong MAC), which is what happens with remote
  spoofed sources. Without them we measured a lab-only artifact (see
  *Problems hit*).
- **Measure the legit client's success, not only counters.** Counters say
  what the firewall did; only an actual client says whether service
  survived.
- **Run with cookies both on and off.** With cookies on (the default),
  Linux alone keeps the client working, which hides what the firewall
  contributes. Off isolates the firewall; on shows the real deployment.
- **`fw load` mounts bpffs itself** rather than putting a `mount` into
  `setup_net.sh`: the firewall needs it, not the test network, and bpftool
  behaves the same way.
- **Not in `tests/run.sh`.** The demo takes ~1 min, needs 100 % of several
  CPUs and produces noisy timing figures; the test suite checks exact,
  deterministic counter deltas. The demo's job is to show the effect, not to
  pass/fail.

### Problems hit

1. **`fw load` failed: `failed to mkdir /sys/fs/bpf/xdp_fw/src_rules: No
   such file or directory`.** After a WSL restart, bpffs wasn't mounted at
   `/sys/fs/bpf`. Fixed in `fw load` (`ensure_bpffs()`); added to
   TROUBLESHOOTING.md.
2. **Peak half-open count above the cap (710 with a cap of 256).** The new
   listener's count included the previous scenario's half-open
   connections: closing a listener doesn't free them at once, each is
   dropped when its SYN-ACK retransmit timer next fires (~1 s). Fixed by
   waiting until `ss` shows none before starting.
3. **The legit client succeeded when it should have failed (fw-multi,
   cookies off, 26/26).** After its first successful connect, the kernel had
   cached TCP metrics for 10.0.0.2, so it counted as *proven* and was exempt
   from the ¾-full drop. Real first-time visitors don't get that. Fixed with
   `tcp_no_metrics_save=1` for the duration of the demo.
4. **The SYN queue drained by itself (256 → 213 → 193) although nothing
   removed entries.** We added a per-second timeline to see this. Cause:
   with no ARP entry for the spoofed address, the host's SYN-ACKs waited in
   the neighbour's small unresolved queue (`unres_qlen_bytes`). After ~3 s
   of unanswered ARP probes the neighbour became FAILED; the kernel sent an
   ICMP host-unreachable for every queued SYN-ACK back to the local stack,
   and TCP treated it as a fatal error for those requests (`tcp_req_err()`)
   and deleted them, ~40 at a time. This is why the legit client got 1 failure and then
   15 successes. A real flood (remote spoofed sources behind a gateway) has
   no such effect. Fixed with permanent fake ARP entries. It also explained
   an unexpected `kdrops = 64`, which disappeared with the fix.

   Lesson: when a measurement looks too good, find the mechanism before
   publishing it. Here a time series was enough to show it.

### How to test it

```bash
sudo ./setup_net.sh                       # after a WSL restart
make
sudo demo/syn_flood.sh --no-syncookies    # ~35 s; sysctls restored on exit
sudo demo/syn_flood.sh                    # cookies on (system default)
# options: --duration S (default 8), --sources N (default 8), --backlog N (default 1024)
```

Expected (cookies off): `no-fw` legit `0/2`; `fw` legit `30/30` with
`synrecv` 256 and a flat timeline; `fw-multi` legit `0/2`. With cookies on:
`30/30` in all three. `sent` varies with CPU speed; the shape doesn't.

Afterwards nothing is left behind: `sysctl net.ipv4.tcp_syncookies`
shows the old value, `ip neigh show dev veth0` has no 10.0.0.10X entries,
and the firewall is unloaded.

### Viva / interview questions

1. **What does a SYN flood exhaust, and why does spoofing help the
   attacker?** The listener's SYN queue (half-open connections). Spoofed
   sources never send the final ACK, so slots stay taken until the SYN-ACK
   retries run out (~1 min), and the attacker never receives the replies,
   so it doesn't need to handle them.

2. **How do SYN cookies work, and what do they cost?** When the queue is
   full, the server encodes the connection's parameters in the SYN-ACK's
   sequence number and stores nothing; the client's ACK carries the cookie
   back and the connection is rebuilt. Cost: a SYN-ACK per flood SYN (CPU
   and backscatter), and limited TCP options.

3. **If Linux has SYN cookies, why bother with an XDP firewall?** Cookies
   keep service alive but the kernel still does full work for every flood
   packet. XDP drops 99.9 %+ of it before any allocation; we measured about
   half the softirq CPU per packet even in generic mode.

4. **Why did the single-source flood not hurt the legit client with the
   firewall on?** The half-open cap (256) held the attacker below the
   kernel's ¾-full threshold (384), so the kernel never dropped SYNs.

5. **Why did eight sources break it?** Limits are per source: 8 × 256 =
   2048 > 384. An attacker who can spoof N addresses gets N times the
   allowance. Defences: a global cap, cookies, or validating sources
   (e.g. SYN proxy / cookies in XDP).

6. **What is a "proven" peer, and how did it distort the first
   measurement?** A peer with cached TCP metrics from an earlier
   connection; with cookies off, the kernel lets it through even when the
   queue is ¾ full. Our client became proven after one success, so it
   wasn't experiencing what a new visitor would.

7. **What is backscatter, and how did the demo avoid it?** The victim's
   replies to spoofed addresses. The demo spoofs unused addresses on the
   local veth subnet, with fake ARP entries, so replies never leave the
   machine.

8. **Why did the queue shrink by itself in the first runs?** ARP for the
   spoofed address failed; the kernel turned the queued SYN-ACKs into ICMP
   host-unreachable errors, and TCP deletes a request on such an error.
   A lab artifact, fixed with permanent fake ARP entries.

9. **Why aren't these numbers a benchmark?** WSL2, a veth pair, generic XDP
   (runs after `sk_buff` allocation), and the attacker on the same CPUs as
   the victim. They show the *direction* of the effect. Real figures need
   native XDP on real NICs with a separate attacker machine (milestone 9).

10. **Why measure the legit client rather than just the drop counters?**
    Counters show what the firewall did, not whether service survived; e.g.
    the firewall could drop the flood and still let enough through to fill
    the queue (fw-multi).
