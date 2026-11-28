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

#endif
