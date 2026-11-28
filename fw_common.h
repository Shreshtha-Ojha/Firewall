// Definitions shared by the XDP program (xdp_fw.c) and the control tool (fw.c).
// Map key/value layouts MUST match on both sides, so they live only here.
#ifndef FW_COMMON_H
#define FW_COMMON_H

#include <linux/types.h>

// Indices into the `stats` array map.
enum stat_idx {
    STAT_NON_IPV4 = 0,  // ARP, IPv6, ...
    STAT_TCP,
    STAT_UDP,
    STAT_ICMP,
    STAT_OTHER_L4,
    STAT_MALFORMED,     // truncated / bogus headers (dropped)
    STAT_DROPPED,       // dropped by a rule
    STAT_FRAGMENT,      // non-first IP fragment (no L4 header to inspect)
    STAT_CT_NEW,        // conntrack entries created
    STAT_MAX,
};

// Values stored in the rule maps.
enum action {
    ACT_PASS = 0,
    ACT_DROP = 1,
};

// `src_rules` LPM trie key. Layout fixed by the kernel: u32 prefix length
// (host byte order) followed by the address (network byte order, because
// the trie matches bits from the most significant end).
struct lpm_v4_key {
    __u32 prefixlen;
    __u32 addr;
};

// `port_rules` hash key, e.g. {IPPROTO_TCP, 0, htons(22)} -> DROP.
// `pad` is explicit so there are no hidden padding bytes: the map hashes
// every key byte, and the verifier rejects uninitialised stack bytes.
struct port_key {
    __u8  proto;    // IPPROTO_TCP / IPPROTO_UDP
    __u8  pad;      // always 0
    __u16 dport;    // NETWORK byte order, as in the packet
};

// ---- Connection tracking (milestone 5) ----

// Normalised flow key: the endpoint with the smaller (addr, port) is always
// stored as "lo", so packets in BOTH directions build the same key and find
// the same entry with a single lookup. Addresses/ports in network order.
// 16 bytes, no hidden padding (explicit pad[3]).
struct ct_key {
    __u32 addr_lo;
    __u32 addr_hi;
    __u16 port_lo;
    __u16 port_hi;
    __u8  proto;
    __u8  pad[3];   // always 0
};

// Simplified TCP connection states (flags only; no sequence-number checks).
enum ct_state {
    CT_NONE = 0,
    CT_SYN_SENT,        // initiator's SYN seen
    CT_SYN_RECV,        // responder's SYN+ACK seen
    CT_ESTABLISHED,     // initiator's ACK completed the handshake
    CT_FIN_WAIT,        // one side has sent FIN
    CT_CLOSED,          // both FINs, or an RST
    CT_STATE_MAX,
};

// ct_entry.state packs the state (low byte) and which sides have sent FIN,
// so one 32-bit compare-and-swap updates all of it atomically.
#define CT_STATE_MASK   0x00ffu
#define CT_FIN_ORIG     0x0100u
#define CT_FIN_REPLY    0x0200u

// TCP flags in the compact form passed to the state machine.
#define CT_TCP_SYN  0x01
#define CT_TCP_ACK  0x02
#define CT_TCP_FIN  0x04
#define CT_TCP_RST  0x08

// Per-connection state. "orig" = direction of the packet that created the
// entry (the initiator -> responder); "reply" = the opposite direction.
struct ct_entry {
    __u64 created_ns;     // bpf_ktime_get_ns() = CLOCK_MONOTONIC
    __u64 last_seen_ns;
    __u64 pkts_orig;
    __u64 pkts_reply;
    __u32 state;          // enum ct_state | CT_FIN_* bits; updated with CAS
    __u8  orig_is_lo;     // 1 if the initiator is the (addr_lo, port_lo) side
    __u8  pad[3];
};

#define CT_MAX_ENTRIES 65536

// Fail the build (kernel AND user side) if a compiler ever inserts hidden
// padding into a map key/value: both sides must agree byte for byte.
_Static_assert(sizeof(struct lpm_v4_key) == 8,  "lpm_v4_key layout");
_Static_assert(sizeof(struct port_key)   == 4,  "port_key layout");
_Static_assert(sizeof(struct ct_key)     == 16, "ct_key layout");
_Static_assert(sizeof(struct ct_entry)   == 40, "ct_entry layout");

#endif
