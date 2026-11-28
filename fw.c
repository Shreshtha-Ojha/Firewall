// fw: user-space control tool for the XDP firewall.
//
//   fw load <ifname>     load xdp_fw, pin its maps, attach (generic mode)
//   fw unload <ifname>   detach and remove the pinned maps
//   fw stats             print packet counters
//
// The XDP program and its maps outlive this process: the interface holds a
// reference to the program, and the maps are pinned under PIN_DIR so later
// invocations (fw stats, fw add, ...) can find them.
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <linux/if_link.h>     // XDP_FLAGS_*
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "fw_common.h"
#include "xdp_fw.skel.h"

#define PIN_DIR "/sys/fs/bpf/xdp_fw"

// Every map the program defines, by name. Used for pinning and cleanup.
static const char *const map_names[] = { "stats", "src_rules", "port_rules" };
#define N_MAPS (sizeof(map_names) / sizeof(map_names[0]))

static const char *const stat_names[STAT_MAX] = {
    [STAT_NON_IPV4]  = "non_ipv4",
    [STAT_TCP]       = "tcp",
    [STAT_UDP]       = "udp",
    [STAT_ICMP]      = "icmp",
    [STAT_OTHER_L4]  = "other_l4",
    [STAT_MALFORMED] = "malformed",
    [STAT_DROPPED]   = "dropped",
    [STAT_FRAGMENT]  = "fragment",
};

static void pin_path(char *buf, size_t n, const char *map)
{
    snprintf(buf, n, "%s/%s", PIN_DIR, map);
}

static int ifindex_of(const char *ifname)
{
    unsigned int idx = if_nametoindex(ifname);
    if (!idx)
        fprintf(stderr, "unknown interface '%s'\n", ifname);
    return (int)idx;
}

static int cmd_load(const char *ifname)
{
    int ifindex = ifindex_of(ifname);
    if (!ifindex)
        return 1;

    // open: parse the embedded ELF, but create nothing in the kernel yet
    struct xdp_fw *skel = xdp_fw__open();
    if (!skel) {
        fprintf(stderr, "failed to open BPF object: %s\n", strerror(errno));
        return 1;
    }

    // Must happen between open and load: at load time libbpf either reuses
    // an existing compatible pinned map at this path or creates + pins one.
    // Only OUR maps are pinned. The object also has libbpf-internal maps
    // (e.g. "xdp_fw.rodata" holding bpf_printk format strings); they don't
    // need pinning, and bpffs rejects names containing '.' with EPERM.
    for (size_t i = 0; i < N_MAPS; i++) {
        struct bpf_map *map = bpf_object__find_map_by_name(skel->obj, map_names[i]);
        char path[256];
        pin_path(path, sizeof(path), map_names[i]);
        if (!map || bpf_map__set_pin_path(map, path)) {
            fprintf(stderr, "failed to set pin path for map '%s'\n", map_names[i]);
            goto fail;
        }
    }

    // load: create maps, run the verifier, JIT the program
    int err = xdp_fw__load(skel);
    if (err) {
        fprintf(stderr, "failed to load BPF program: %s\n", strerror(-err));
        goto fail;
    }

    // SKB_MODE = generic XDP (all WSL supports).
    // UPDATE_IF_NOEXIST = refuse to silently replace a program already there.
    __u32 flags = XDP_FLAGS_SKB_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST;
    err = bpf_xdp_attach(ifindex, bpf_program__fd(skel->progs.xdp_fw), flags, NULL);
    if (err) {
        fprintf(stderr, "failed to attach to %s: %s\n", ifname, strerror(-err));
        if (err == -EBUSY || err == -EEXIST)
            fprintf(stderr, "an XDP program is already attached; "
                            "run: fw unload %s\n", ifname);
        goto fail;
    }

    printf("attached xdp_fw to %s (generic mode), maps pinned in %s\n",
           ifname, PIN_DIR);
    // Closing our fds is fine: the interface keeps the program alive and the
    // pins keep the maps alive.
    xdp_fw__destroy(skel);
    return 0;

fail:
    xdp_fw__destroy(skel);
    return 1;
}

static int cmd_unload(const char *ifname)
{
    int ifindex = ifindex_of(ifname);
    if (!ifindex)
        return 1;

    int rc = 0;
    // bpf_xdp_detach succeeds even when nothing is attached, so check first.
    __u32 prog_id = 0;
    if (!bpf_xdp_query_id(ifindex, XDP_FLAGS_SKB_MODE, &prog_id) && !prog_id)
        printf("no XDP program attached to %s\n", ifname);
    int err = bpf_xdp_detach(ifindex, XDP_FLAGS_SKB_MODE, NULL);
    if (err) {
        fprintf(stderr, "failed to detach from %s: %s\n", ifname, strerror(-err));
        rc = 1;
    }

    // Removing the pin drops the last reference, so the kernel frees the map
    // (and every rule in it).
    for (size_t i = 0; i < N_MAPS; i++) {
        char path[256];
        pin_path(path, sizeof(path), map_names[i]);
        if (unlink(path) && errno != ENOENT) {
            fprintf(stderr, "failed to remove %s: %s\n", path, strerror(errno));
            rc = 1;
        }
    }
    rmdir(PIN_DIR);   // only succeeds once empty; ignore failure

    if (!rc && prog_id)
        printf("detached prog id %u from %s, removed pinned maps\n", prog_id, ifname);
    else if (!rc)
        printf("removed any pinned maps\n");
    return rc;
}

static int open_pinned(const char *map)
{
    char path[256];
    pin_path(path, sizeof(path), map);
    int fd = bpf_obj_get(path);
    if (fd < 0) {
        int e = errno;
        fprintf(stderr, "cannot open %s: %s\n", path, strerror(e));
        if (e == EACCES || e == EPERM)
            fprintf(stderr, "hint: run as root (sudo)\n");
        else if (e == ENOENT)
            fprintf(stderr, "hint: firewall not loaded; run: fw load <ifname>\n");
    }
    return fd;
}

static int cmd_stats(void)
{
    int fd = open_pinned("stats");
    if (fd < 0)
        return 1;

    for (__u32 i = 0; i < STAT_MAX; i++) {
        __u64 val = 0;
        if (bpf_map_lookup_elem(fd, &i, &val)) {
            fprintf(stderr, "lookup of stat %u failed: %s\n", i, strerror(errno));
            close(fd);
            return 1;
        }
        printf("%-10s %llu\n", stat_names[i], (unsigned long long)val);
    }
    close(fd);
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage:\n"
            "  %s load <ifname>\n"
            "  %s unload <ifname>\n"
            "  %s stats\n",
            prog, prog, prog);
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "load"))
        return cmd_load(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "unload"))
        return cmd_unload(argv[2]);
    if (argc == 2 && !strcmp(argv[1], "stats"))
        return cmd_stats();
    usage(argv[0]);
    return 2;
}
