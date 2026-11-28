// XDP firewall.
//  - Milestone 2: verifier-safe parsing Ethernet -> IPv4 -> TCP/UDP.
//  - Milestone 3: stateless rules from BPF maps (step 2: CIDR source rules via LPM trie).
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

enum stat_idx {
    STAT_NON_IPV4 = 0,  // ARP, IPv6, ...
    STAT_TCP,
    STAT_UDP,
    STAT_ICMP,
    STAT_OTHER_L4,
    STAT_MALFORMED,     // truncated / bogus headers
    STAT_DROPPED,       // dropped by a rule
    STAT_MAX,
};

enum action {
    ACT_PASS = 0,
    ACT_DROP = 1,
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

// LPM trie key. The layout is fixed by the kernel: a u32 prefix length
// (host byte order) followed by the address bytes (network byte order,
// because the trie matches bits from the most significant end).
struct lpm_v4_key {
    __u32 prefixlen;
    __u32 addr;
};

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

static __always_inline void count(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

SEC("xdp")
int xdp_fw(struct xdp_md *ctx)
{
    // ctx->data / data_end are __u32 in the uapi struct; the kernel rewrites
    // these loads into real pointers. The (long) cast is the standard idiom.
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // ---- L2: Ethernet ----
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)       // need 14 bytes before touching eth->*
        goto malformed;

    // h_proto is big-endian on the wire. Compare against a byte-swapped
    // constant (bpf_htons is evaluated at compile time) instead of swapping
    // the packet field on every packet.
    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        count(STAT_NON_IPV4);
        return XDP_PASS;
    }

    // ---- L3: IPv4 ----
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)        // fixed 20-byte part first...
        goto malformed;

    __u32 ip_hlen = ip->ihl * 4;            // ...then the real, variable length
    if (ip_hlen < sizeof(*ip))              // ihl < 5 is illegal
        goto malformed;
    if ((void *)ip + ip_hlen > data_end)    // options must fit in the packet too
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

    void *l4 = (void *)ip + ip_hlen;

    // ---- L4 ----
    switch (ip->protocol) {
    case IPPROTO_TCP: {
        struct tcphdr *tcp = l4;
        // Even though we checked ip+ip_hlen above, tcp is a NEW range we
        // haven't proven yet, so it needs its own check.
        if ((void *)(tcp + 1) > data_end)
            goto malformed;
        count(STAT_TCP);
        // Ports are big-endian too; convert only for printing.
        bpf_printk("tcp %pI4:%u -> %pI4:%u",
                   &ip->saddr, bpf_ntohs(tcp->source),
                   &ip->daddr, bpf_ntohs(tcp->dest));
        break;
    }
    case IPPROTO_UDP: {
        // TODO(you): parse the UDP header the same way as TCP above.
        //  - lay a struct udphdr over l4
        //  - bounds-check it before reading any field
        //  - count(STAT_UDP), and bpf_printk the ports like the TCP case
        // Note: struct udphdr's port fields are also named source / dest.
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
    count(STAT_MALFORMED);
    return XDP_PASS;   // in milestone 3 we'll likely make this XDP_DROP
}

char LICENSE[] SEC("license") = "GPL";
