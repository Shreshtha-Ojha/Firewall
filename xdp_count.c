#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// A "map": shared memory between kernel and user space.
// Array with 1 slot, holding a 64-bit counter.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} pkt_count SEC(".maps");

// This function runs for EVERY packet arriving on the interface.
SEC("xdp")
int count_packets(struct xdp_md *ctx)
{
    __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&pkt_count, &key);
    if (count)                          // the verifier FORCES this null check
        __sync_fetch_and_add(count, 1); // atomic: many CPUs may run this at once
    return XDP_DROP;                    // let the packet continue normally
}

char LICENSE[] SEC("license") = "GPL";
