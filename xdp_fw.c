// XDP firewall (ingress) + TC egress observer, sharing one set of maps.
//  - Milestone 2: verifier-safe parsing Ethernet -> IPv4 -> TCP/UDP.
//  - Milestone 3: stateless rules from BPF maps:
//      CIDR source rules (LPM trie) + protocol/destination-port rules (hash).
//  - Milestone 4: shared definitions moved to fw_common.h.
//  - Milestone 5: connection tracking (step 1: record TCP flows, observe only;
//      step 2: TC egress program records our outgoing packets too;
//      step 3: TCP state machine, updated lock-free with compare-and-swap;
//      step 4: enforcement (drop TCP of unknown connections) + idle timeouts).
//  - Weak-point fix: per-packet bpf_printk only when loaded with --debug.
//  - Weak-point fix: IPv6 dropped by default (`config` map, `fw set ipv6`).
//  - Weak-point fix: optional loose pickup (`fw set pickup loose`).
//  - Milestone 6, step 1: per-source SYN rate limit (GCRA, lock-free).
//  - Milestone 6, step 2: per-source cap on half-open connections.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>      // TC_ACT_OK
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fw_common.h"

// Fragment-offset bits of iphdr->frag_off (host order; the kernel's own
// IP_OFFSET lives in a non-uapi header, so we define it here).
#define IP_FRAG_OFFSET 0x1FFF

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

// Runtime settings (enum cfg_idx), written by `fw set`. Zero = safe default.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CFG_MAX);
    __type(key, __u32);
    __type(value, __u32);
} config SEC(".maps");

// Per-source-IP SYN limiter state: key = IPv4 source address (network
// order), value = GCRA "theoretical arrival time" in ns (see syn_limited()).
// LRU: a flood from many (spoofed) sources evicts old entries instead of
// filling the map; an evicted source just starts with a full burst again.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, SYN_RATE_ENTRIES);
    __type(key, __u32);
    __type(value, __u64);
} syn_rate SEC(".maps");

// Per-source-IP count of half-open connections it initiated (inbound SYNs),
// packed with the time of the last reservation: see HO_* in fw_common.h.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, HALFOPEN_ENTRIES);
    __type(key, __u32);
    __type(value, __u64);
} halfopen SEC(".maps");

// Source-address rules, e.g. 10.0.0.0/24 -> DROP, 10.0.0.5/32 -> PASS.
// A lookup returns the value of the LONGEST matching prefix.
// Written by user space at runtime, read per packet.
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __type(key, struct lpm_v4_key);
    __type(value, __u32);                   // enum action
    __uint(map_flags, BPF_F_NO_PREALLOC);   // required for LPM tries
} src_rules SEC(".maps");

// Protocol + destination-port rules, e.g. {IPPROTO_TCP, 0, 22} -> DROP.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct port_key);
    __type(value, __u32);                   // enum action
} port_rules SEC(".maps");

// Connection table. LRU so that when it's full (e.g. during a SYN flood) the
// least-recently-used entry is evicted, instead of inserts failing and no new
// connection ever being tracked again.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, CT_MAX_ENTRIES);
    __type(key, struct ct_key);
    __type(value, struct ct_entry);
} conntrack SEC(".maps");

// Debug tracing switch, set by `fw load <if> --debug` BEFORE the program is
// loaded. `const volatile` puts it in .rodata, which libbpf freezes at load
// time, so the verifier knows its exact value: with fw_debug == 0 every
// `if (fw_debug)` branch is provably dead and is removed, so tracing costs
// nothing when off. (`volatile` stops clang from folding the 0 at compile
// time, which would make the switch impossible to flip from user space.)
const volatile __u8 fw_debug = 0;

// bpf_printk only when debugging. Output: /sys/kernel/debug/tracing/trace_pipe
#define DBG(fmt, ...)                       \
    do {                                    \
        if (fw_debug)                       \
            bpf_printk(fmt, ##__VA_ARGS__); \
    } while (0)

// Read a runtime setting. A missing entry reads as 0, the safe default.
static __always_inline __u32 cfg_get(__u32 idx)
{
    __u32 *v = bpf_map_lookup_elem(&config, &idx);
    return v ? *v : 0;
}

static __always_inline void count(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// Returns 1 if a port rule says DROP. dport is in network byte order.
static __always_inline int port_rule_drops(__u8 proto, __u16 dport)
{
    struct port_key key = {
        .proto = proto,
        .pad   = 0,
        .dport = dport,
    };
    __u32 *act = bpf_map_lookup_elem(&port_rules, &key);
    return act && *act == ACT_DROP;
}

static __always_inline __u8 tcp_flags_of(const struct tcphdr *tcp)
{
    return (tcp->syn ? CT_TCP_SYN : 0) | (tcp->ack ? CT_TCP_ACK : 0) |
           (tcp->fin ? CT_TCP_FIN : 0) | (tcp->rst ? CT_TCP_RST : 0);
}

// Pure function: next packed state (enum ct_state | CT_FIN_* bits) given the
// current one, the packet's direction and its TCP flags. No side effects, so
// it can be recomputed safely when a compare-and-swap has to retry.
static __always_inline __u32 ct_next_state(__u32 cur, int dir_orig, __u8 f)
{
    __u32 s    = cur & CT_STATE_MASK;
    __u32 fins = cur & (CT_FIN_ORIG | CT_FIN_REPLY);

    if (f & CT_TCP_RST)                         // either side aborts
        return CT_CLOSED | fins;

    if (s == CT_CLOSED) {
        // Port reuse: a fresh SYN from the initiator starts over.
        if (dir_orig && (f & CT_TCP_SYN) && !(f & CT_TCP_ACK))
            return CT_SYN_SENT;
        return cur;
    }

    if (s == CT_SYN_SENT && !dir_orig && (f & CT_TCP_SYN) && (f & CT_TCP_ACK))
        s = CT_SYN_RECV;                        // responder's SYN+ACK
    else if (s == CT_SYN_RECV && dir_orig && (f & CT_TCP_ACK) && !(f & CT_TCP_SYN))
        s = CT_ESTABLISHED;                     // initiator's ACK
    // (no else: the handshake-completing ACK may itself carry a FIN)

    if ((s == CT_ESTABLISHED || s == CT_FIN_WAIT) && (f & CT_TCP_FIN)) {
        fins |= dir_orig ? CT_FIN_ORIG : CT_FIN_REPLY;
        s = (fins == (CT_FIN_ORIG | CT_FIN_REPLY)) ? CT_CLOSED : CT_FIN_WAIT;
    }
    return s | fins;
}

// ---- Half-open accounting (milestone 6, step 2) ----

enum ho_result {
    HO_UNCOUNTED = 0,   // cap off (or limiter entry vanished): create, don't count
    HO_RESERVED,        // slot taken: create the entry with CT_HO_COUNTED
    HO_FULL,            // source at its cap: drop the SYN
};

// Try to take one half-open slot for `src`. One packed u64 (count + time of
// last reservation) updated by compare-and-swap, as in syn_limited().
static __always_inline int ho_reserve(__u32 src, __u64 now)
{
    __u32 max = cfg_get(CFG_HALFOPEN_MAX);
    if (max == CFG_OFF)
        return HO_UNCOUNTED;
    if (max == 0)
        max = HALFOPEN_DEFAULT;
    __u32 units = (__u32)(now >> HO_UNIT_SHIFT);

    __u64 *vp = bpf_map_lookup_elem(&halfopen, &src);
    if (!vp) {
        __u64 v = HO_PACK(units, 1);
        if (!bpf_map_update_elem(&halfopen, &src, &v, BPF_NOEXIST))
            return HO_RESERVED;
        // Another CPU created it first: fall through to the CAS on theirs.
        vp = bpf_map_lookup_elem(&halfopen, &src);
        if (!vp)
            return HO_UNCOUNTED;
    }

    #pragma unroll
    for (int i = 0; i < 3; i++) {
        __u64 old = *(volatile __u64 *)vp;
        __u32 n   = HO_COUNT(old);
        // Self-healing: LRU eviction of conntrack entries has no callback,
        // so a count can leak upwards. If this source hasn't reserved a slot
        // for longer than the half-open timeout, every entry it was counted
        // for has (almost certainly) expired: start from 0.
        // SIGNED difference: another CPU may have stored a unit one step
        // NEWER than our `units`; unsigned, -1 would wrap to ~4e9 and
        // wrongly reset a live count. (Signed 32-bit also survives the
        // counter's wrap-around, after ~146 years.)
        if ((__s32)(units - HO_UNITS(old)) > HO_RESET_UNITS)
            n = 0;
        if (n >= max)
            return HO_FULL;
        if (__sync_val_compare_and_swap(vp, old, HO_PACK(units, n + 1)) == old)
            return HO_RESERVED;
    }
    return HO_FULL;     // heavy contention on one source = flood: fail closed
}

// Give a slot back. Never goes below 0. Losing 3 CAS races leaks one slot,
// which the self-reset in ho_reserve() eventually heals.
static __always_inline void ho_release(__u32 src)
{
    __u64 *vp = bpf_map_lookup_elem(&halfopen, &src);
    if (!vp)
        return;             // evicted: nothing to give back
    #pragma unroll
    for (int i = 0; i < 3; i++) {
        __u64 old = *(volatile __u64 *)vp;
        __u32 n   = HO_COUNT(old);
        if (n == 0)
            return;
        if (__sync_val_compare_and_swap(vp, old, HO_PACK(HO_UNITS(old), n - 1)) == old)
            return;
    }
}

static __always_inline int ct_is_halfopen(__u32 packed)
{
    __u32 s = packed & CT_STATE_MASK;
    return s == CT_SYN_SENT || s == CT_SYN_RECV;
}

// ct_track() verdicts.
enum ct_verdict {
    CT_UNTRACKED = 0,   // belongs to no connection (caller drops on ingress)
    CT_TRACKED,         // existing or newly created connection
    CT_HALFOPEN_FULL,   // new SYN, but its source is at the half-open cap
};

// Record a packet in the connection table. Addresses/ports in network order.
// Existing, live flow: update last-seen time, per-direction packet counter,
// and TCP state. Expired flow: delete it and treat the packet as unknown.
// Unknown flow: create an entry only if this packet opens a connection
// (SYN without ACK), so stray packets can't fill the table. In loose pickup
// mode (CFG_CT_LOOSE), a mid-stream packet (ACK, no SYN/RST) also creates
// one: the connection is adopted as ESTABLISHED.
//
// `ingress`: 1 from XDP, 0 from TC egress. Only inbound SYNs (a remote
// initiator) are counted against the half-open cap.
// Returns an enum ct_verdict; the caller decides what each means.
static __always_inline int ct_track(__u8 proto, __u32 saddr, __u16 sport,
                                    __u32 daddr, __u16 dport, __u8 flags,
                                    int ingress)
{
    // Normalise: smaller (addr, port) endpoint goes in the "lo" slot. Any
    // consistent total order works, so we compare the raw network-order
    // values and skip the byte swaps.
    __u8 src_is_lo = saddr < daddr || (saddr == daddr && sport <= dport);

    struct ct_key key = {};                 // zeroes pad[] too
    key.proto = proto;
    if (src_is_lo) {
        key.addr_lo = saddr; key.port_lo = sport;
        key.addr_hi = daddr; key.port_hi = dport;
    } else {
        key.addr_lo = daddr; key.port_lo = dport;
        key.addr_hi = saddr; key.port_hi = sport;
    }

    __u64 now = bpf_ktime_get_ns();
    struct ct_entry *e = bpf_map_lookup_elem(&conntrack, &key);
    if (e) {
        // Lazy expiry: no GC walks the table; whoever touches a dead entry
        // removes it. `now > last` guards against another CPU having stored
        // a slightly LATER timestamp than our `now`: unsigned now - last
        // would wrap to a huge value and wrongly expire a live connection.
        __u64 last = e->last_seen_ns;
        __u32 st   = *(volatile __u32 *)&e->state;
        // The initiator's address, for half-open accounting.
        __u32 initiator = e->orig_is_lo ? key.addr_lo : key.addr_hi;
        if (now > last && now - last > ct_timeout_s(st) * 1000000000ULL) {
            // Only the CPU whose delete succeeds counts and releases, so a
            // race between two CPUs can't release the same slot twice.
            if (!bpf_map_delete_elem(&conntrack, &key)) {
                count(STAT_CT_EXPIRED);
                if (st & CT_HO_COUNTED)
                    ho_release(initiator);
            }
            goto unknown;           // e is not used after this point
        }

        // Same side as the initiator -> original direction.
        int dir_orig = (src_is_lo == e->orig_is_lo);

        // A SYN from the initiator on a half-open entry that isn't counted
        // against the half-open cap: it was created while the cap was off
        // (or raced). Without this check such SYNs would pass uncapped
        // forever, e.g. a flood that started before `fw set halfopen-max`
        // (found by the milestone 8 attack demo). Count the entry now, or
        // refuse the SYN if the source is full. Before the last-seen update,
        // so a refused SYN doesn't keep the entry alive.
        if (ingress && dir_orig && (flags & CT_TCP_SYN) && !(flags & CT_TCP_ACK) &&
            ct_is_halfopen(st) && !(st & CT_HO_COUNTED)) {
            int r = ho_reserve(initiator, now);
            if (r == HO_FULL)
                return CT_HALFOPEN_FULL;
            if (r == HO_RESERVED) {
                // Set the bit with a CAS (TC egress may be changing the
                // state). If the entry left half-open or another CPU
                // counted it first, the slot isn't needed: give it back.
                int counted = 0;
                #pragma unroll
                for (int i = 0; i < 3; i++) {
                    __u32 old = *(volatile __u32 *)&e->state;
                    if (!ct_is_halfopen(old) || (old & CT_HO_COUNTED))
                        break;
                    if (__sync_val_compare_and_swap(&e->state, old,
                                                    old | CT_HO_COUNTED) == old) {
                        counted = 1;
                        break;
                    }
                }
                if (!counted)
                    ho_release(initiator);
            }
        }

        // Plain store: if two CPUs race, either timestamp is fine.
        e->last_seen_ns = now;
        if (dir_orig)
            __sync_fetch_and_add(&e->pkts_orig, 1);
        else
            __sync_fetch_and_add(&e->pkts_reply, 1);

        // XDP (ingress) and TC (egress) may update the same entry at the
        // same time on different CPUs. Compare-and-swap: write the new state
        // only if nobody changed it since we read it; otherwise re-read and
        // recompute. 3 attempts is plenty (contention is per connection).
        #pragma unroll
        for (int i = 0; i < 3; i++) {
            // volatile: force a fresh load from the map on every attempt
            __u32 old = *(volatile __u32 *)&e->state;
            __u32 nxt = ct_next_state(old, dir_orig, flags);
            // ct_next_state() knows nothing about CT_HO_COUNTED: carry it
            // over while the entry is still half-open, drop it otherwise.
            if ((old & CT_HO_COUNTED) && ct_is_halfopen(nxt))
                nxt |= CT_HO_COUNTED;
            if (nxt == old)
                break;                          // nothing to change
            if (__sync_val_compare_and_swap(&e->state, old, nxt) == old) {
                // We won. If this transition left half-open, we (and only
                // we) give the initiator's slot back.
                if ((old & CT_HO_COUNTED) && !(nxt & CT_HO_COUNTED))
                    ho_release(initiator);
                break;
            }
        }
        return CT_TRACKED;
    }

unknown:;
    __u32 state;
    __u32 stat;
    if ((flags & CT_TCP_SYN) && !(flags & CT_TCP_ACK)) {
        state = CT_SYN_SENT;                    // a new connection
        stat  = STAT_CT_NEW;
        if (ingress) {
            int r = ho_reserve(saddr, now);
            if (r == HO_FULL)
                return CT_HALFOPEN_FULL;
            if (r == HO_RESERVED)
                state |= CT_HO_COUNTED;
        }
    } else if ((flags & CT_TCP_ACK) && !(flags & (CT_TCP_SYN | CT_TCP_RST)) &&
               cfg_get(CFG_CT_LOOSE)) {
        // Loose pickup: an ACK with no SYN/RST is mid-stream traffic of a
        // connection we never saw open (e.g. one that existed before
        // `fw load`). Adopt it as ESTABLISHED, then apply this packet's own
        // flags so an adopting FIN+ACK lands in FIN_WAIT. We can't know who
        // initiated it; the sender of this first packet is recorded as
        // "orig". SYN-ACKs are not adopted: they answer a SYN, and a SYN we
        // didn't see means the handshake isn't ours.
        state = ct_next_state(CT_ESTABLISHED, 1, flags);
        stat  = STAT_CT_ADOPTED;
    } else {
        return CT_UNTRACKED;
    }

    struct ct_entry new_e = {
        .created_ns   = now,
        .last_seen_ns = now,
        .pkts_orig    = 1,
        .state        = state,
        .orig_is_lo   = src_is_lo,
    };
    // BPF_NOEXIST: if another CPU inserted the same flow a moment ago
    // (e.g. a retransmitted SYN), keep its entry rather than overwrite it.
    if (!bpf_map_update_elem(&conntrack, &key, &new_e, BPF_NOEXIST))
        count(stat);
    else if (state & CT_HO_COUNTED)
        ho_release(saddr);          // lost the insert race: slot not used
    // Even if the insert lost a race (another CPU created it first), the
    // connection is now tracked.
    return CT_TRACKED;
}

// Per-source SYN rate limit, GCRA (Generic Cell Rate Algorithm), which is
// equivalent to a token bucket of size `burst` refilled at `rate` per second,
// but whose whole state is ONE timestamp per source, the "theoretical
// arrival time" (TAT): the time at which the source's bucket would be full
// again. With T = 1 s / rate (time to earn one token) and
// tau = (burst - 1) * T (how far ahead of real time a source may run):
//
//     tat = max(TAT, now)
//     if (tat - now > tau)  -> over the limit: drop, TAT unchanged
//     else                  -> allowed: TAT = tat + T
//
// One u64 means one compare-and-swap updates it atomically from any CPU,
// without bpf_spin_lock (which LRU maps don't support).
// Returns 1 if this SYN must be dropped.
static __always_inline int syn_limited(__u32 saddr, __u64 now)
{
    __u32 rate = cfg_get(CFG_SYN_RATE);
    if (rate == CFG_OFF)
        return 0;
    if (rate == 0)
        rate = SYN_RATE_DEFAULT;
    __u32 burst = cfg_get(CFG_SYN_BURST);
    if (burst == 0 || burst == CFG_OFF)
        burst = SYN_BURST_DEFAULT;

    __u64 T   = 1000000000ULL / rate;       // ns per token; rate >= 1 here
    __u64 tau = (__u64)(burst - 1) * T;

    __u64 *tatp = bpf_map_lookup_elem(&syn_rate, &saddr);
    if (!tatp) {
        // First SYN from this source: allowed, one token used.
        // BPF_NOEXIST: if another CPU created it first, keep theirs.
        __u64 tat = now + T;
        bpf_map_update_elem(&syn_rate, &saddr, &tat, BPF_NOEXIST);
        return 0;
    }

    #pragma unroll
    for (int i = 0; i < 3; i++) {
        __u64 old = *(volatile __u64 *)tatp;
        __u64 tat = old > now ? old : now;
        if (tat - now > tau)
            return 1;                           // bucket empty
        if (__sync_val_compare_and_swap(tatp, old, tat + T) == old)
            return 0;                           // token taken
    }
    // Lost the race 3 times: several CPUs are taking SYNs from this one
    // source at the same moment, which only happens under a flood. Drop.
    return 1;
}

enum parse_result {
    PARSE_OK = 0,
    PARSE_IPV6,
    PARSE_NON_IPV4,     // anything else: ARP, ...
    PARSE_MALFORMED,
};

// Parse Ethernet -> IPv4, shared by the XDP and TC programs. On PARSE_OK,
// *ipp points at the IPv4 header and *l4p just past it (header length taken
// from IHL). Stops at L3 on purpose: the XDP program must run source rules
// before deciding anything about fragments or L4.
static __always_inline int parse_ipv4(void *data, void *data_end,
                                      struct iphdr **ipp, void **l4p)
{
    // ---- L2: Ethernet ----
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)       // need 14 bytes before touching eth->*
        return PARSE_MALFORMED;

    // h_proto is big-endian on the wire. Compare against a byte-swapped
    // constant (bpf_htons is evaluated at compile time) instead of swapping
    // the packet field on every packet.
    if (eth->h_proto == bpf_htons(ETH_P_IPV6))
        return PARSE_IPV6;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return PARSE_NON_IPV4;

    // ---- L3: IPv4 ----
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)        // fixed 20-byte part first...
        return PARSE_MALFORMED;

    __u32 ip_hlen = ip->ihl * 4;            // ...then the real, variable length
    if (ip_hlen < sizeof(*ip))              // ihl < 5 is illegal
        return PARSE_MALFORMED;
    if ((void *)ip + ip_hlen > data_end)    // options must fit in the packet too
        return PARSE_MALFORMED;

    *ipp = ip;
    *l4p = (void *)ip + ip_hlen;
    return PARSE_OK;
}

// Non-first fragment: no L4 header at l4, only payload.
static __always_inline int is_later_fragment(const struct iphdr *ip)
{
    return (ip->frag_off & bpf_htons(IP_FRAG_OFFSET)) != 0;
}

SEC("xdp")
int xdp_fw(struct xdp_md *ctx)
{
    // ctx->data / data_end are __u32 in the uapi struct; the kernel rewrites
    // these loads into real pointers. The (long) cast is the standard idiom.
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct iphdr *ip;
    void *l4;
    int res = parse_ipv4(data, data_end, &ip, &l4);
    if (res == PARSE_IPV6) {
        // We have no IPv6 parser or rules, so passing IPv6 would let it
        // bypass every rule and the conntrack policy. Drop it unless the
        // admin explicitly allowed it (`fw set ipv6 pass`).
        count(STAT_NON_IPV4);
        if (cfg_get(CFG_IPV6_ALLOW))
            return XDP_PASS;
        count(STAT_IPV6_DROPPED);
        return XDP_DROP;
    }
    if (res == PARSE_NON_IPV4) {
        count(STAT_NON_IPV4);
        return XDP_PASS;
    }
    if (res != PARSE_OK)
        goto malformed;

    // ---- Rule check: source-address rules ----
    // Done right after L3 parsing: an IP rule doesn't need the L4 header,
    // so we drop as early (cheaply) as possible.
    // The lookup key is the full address as a /32; the trie finds the most
    // specific stored prefix that contains it.
    struct lpm_v4_key key = {
        .prefixlen = 32,
        .addr      = ip->saddr,
    };
    __u32 *act = bpf_map_lookup_elem(&src_rules, &key);
    if (act && *act == ACT_DROP) {
        count(STAT_DROPPED);
        return XDP_DROP;
    }

    // ---- Fragments ----
    // A non-first fragment carries payload where the L4 header would be;
    // reading "ports" from it would match rules against garbage. Pass it:
    // if the first fragment (which has the real header) is dropped, the
    // receiver can't reassemble the packet anyway.
    if (is_later_fragment(ip)) {
        count(STAT_FRAGMENT);
        return XDP_PASS;
    }

    // ---- L4 ----
    switch (ip->protocol) {
    case IPPROTO_TCP: {
        struct tcphdr *tcp = l4;
        // Even though we checked ip+ip_hlen above, tcp is a NEW range we
        // haven't proven yet, so it needs its own check.
        if ((void *)(tcp + 1) > data_end)
            goto malformed;
        count(STAT_TCP);
        if (port_rule_drops(IPPROTO_TCP, tcp->dest)) {
            count(STAT_DROPPED);
            return XDP_DROP;
        }
        __u8 flags = tcp_flags_of(tcp);
        // Rate-limit connection attempts per source BEFORE conntrack, so a
        // SYN flood from one source can't fill the connection table.
        if ((flags & CT_TCP_SYN) && !(flags & CT_TCP_ACK) &&
            syn_limited(ip->saddr, bpf_ktime_get_ns())) {
            count(STAT_SYN_LIMITED);
            DBG("syn_limited %pI4:%u -> %pI4:%u",
                &ip->saddr, bpf_ntohs(tcp->source),
                &ip->daddr, bpf_ntohs(tcp->dest));
            return XDP_DROP;
        }
        // Only packets that survived the rules create/update state.
        // Stateful policy: a TCP packet must belong to a known connection,
        // or be a SYN opening a new one. Anything else (stray ACK, unsolicited
        // SYN-ACK, RST/FIN for a connection that never existed) is dropped.
        int ct = ct_track(IPPROTO_TCP, ip->saddr, tcp->source, ip->daddr,
                          tcp->dest, flags, 1);
        if (ct == CT_HALFOPEN_FULL) {
            count(STAT_HALFOPEN_LIMITED);
            DBG("halfopen_limited %pI4:%u -> %pI4:%u",
                &ip->saddr, bpf_ntohs(tcp->source),
                &ip->daddr, bpf_ntohs(tcp->dest));
            return XDP_DROP;
        }
        if (ct == CT_UNTRACKED) {
            count(STAT_CT_INVALID);
            // flags: CT_TCP_* bits (1 SYN, 2 ACK, 4 FIN, 8 RST)
            DBG("ct_invalid %pI4:%u -> %pI4:%u flags=%x",
                &ip->saddr, bpf_ntohs(tcp->source),
                &ip->daddr, bpf_ntohs(tcp->dest), flags);
            return XDP_DROP;
        }
        // Ports are big-endian too; convert only for printing.
        DBG("tcp %pI4:%u -> %pI4:%u flags=%x",
            &ip->saddr, bpf_ntohs(tcp->source),
            &ip->daddr, bpf_ntohs(tcp->dest), flags);
        break;
    }
    case IPPROTO_UDP: {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            goto malformed;
        count(STAT_UDP);
        if (port_rule_drops(IPPROTO_UDP, udp->dest)) {
            count(STAT_DROPPED);
            return XDP_DROP;
        }
        break;
    }
    case IPPROTO_ICMP:
        count(STAT_ICMP);
        break;
    default:
        count(STAT_OTHER_L4);
        break;
    }
    return XDP_PASS;

malformed:
    // Drop: no legitimate packet is shorter than its own headers, and passing
    // e.g. a "TCP" packet too short to hold a TCP header would let it slip
    // past port rules unchecked.
    count(STAT_MALFORMED);
    return XDP_DROP;
}

// TC egress: sees the packets this host SENDS on the interface, which XDP
// (ingress only) never does. Observe only: records them in the same
// conntrack map, so connections we open get an entry and replies to inbound
// connections are counted. Never drops.
SEC("tc")
int tc_egress(struct __sk_buff *skb)
{
    // Same direct packet access idiom as XDP. For locally generated TCP
    // packets the headers are in the skb's linear area; if they weren't,
    // the bounds checks below would fail and we'd just skip the packet
    // (bpf_skb_pull_data() could linearise it if that ever matters).
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct iphdr *ip;
    void *l4;
    if (parse_ipv4(data, data_end, &ip, &l4) != PARSE_OK)
        return TC_ACT_OK;
    if (is_later_fragment(ip) || ip->protocol != IPPROTO_TCP)
        return TC_ACT_OK;

    struct tcphdr *tcp = l4;
    if ((void *)(tcp + 1) > data_end)
        return TC_ACT_OK;

    // Observe only: egress never drops, so the verdict is ignored.
    (void)ct_track(IPPROTO_TCP, ip->saddr, tcp->source, ip->daddr, tcp->dest,
                   tcp_flags_of(tcp), 0);
    return TC_ACT_OK;   // continue normally
}

char LICENSE[] SEC("license") = "GPL";
