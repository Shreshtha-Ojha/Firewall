// fw: user-space control tool for the XDP firewall.
//
//   fw load <ifname> [--debug]
//                        load, pin maps, attach xdp_fw (ingress, generic XDP)
//                        and tc_egress (TC egress). --debug: per-packet
//                        bpf_printk tracing (trace_pipe); off = zero cost
//   fw unload <ifname>   detach both and remove the pinned maps
//   fw stats             print packet counters
//   fw add src <a.b.c.d/len> <drop|pass>
//   fw add port <tcp|udp> <port> <drop|pass>
//   fw del src <a.b.c.d/len>
//   fw del port <tcp|udp> <port>
//   fw set ipv6 <drop|pass>               IPv6 policy (default drop), runtime
//   fw set pickup <strict|loose>          conntrack pickup (default strict), runtime
//   fw set syn-rate <N|default|off>       per-source SYN/s limit (default 100)
//   fw set syn-burst <N|default>          per-source SYN burst (default 200)
//   fw set halfopen-max <N|default|off>   half-open conns per source (default 256)
//   fw list
//   fw conntrack                          (alias: fw ct)
//
// The XDP program and its maps outlive this process: the interface holds a
// reference to the program, and the maps are pinned under PIN_DIR so later
// invocations (fw stats, fw add, ...) can find them.
//
// Byte order: rule keys are stored exactly as the fields appear in packets
// (network order), so the XDP hot path never converts. All conversion
// happens here, once, when a human types a rule.
#include <arpa/inet.h>         // inet_pton, inet_ntop, htons, ntohs
#include <errno.h>
#include <stdarg.h>
#include <net/if.h>
#include <netinet/in.h>        // IPPROTO_TCP, IPPROTO_UDP
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>              // clock_gettime(CLOCK_MONOTONIC)
#include <unistd.h>
#include <sys/mount.h>         // mount (bpffs)
#include <sys/statfs.h>        // statfs: is /sys/fs/bpf really bpffs?
#include <linux/magic.h>       // BPF_FS_MAGIC
#include <linux/if_link.h>     // XDP_FLAGS_*
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "fw_common.h"
#include "xdp_fw.skel.h"

#define PIN_DIR "/sys/fs/bpf/xdp_fw"

// Every map the program defines, by name. Used for pinning and cleanup.
static const char *const map_names[] = { "stats", "src_rules", "port_rules", "conntrack",
                                          "config", "syn_rate", "halfopen" };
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
    [STAT_CT_NEW]    = "ct_new",
    [STAT_CT_INVALID]= "ct_invalid",
    [STAT_CT_EXPIRED]= "ct_expired",
    [STAT_IPV6_DROPPED] = "ipv6_dropped",
    [STAT_CT_ADOPTED]   = "ct_adopted",
    [STAT_SYN_LIMITED]  = "syn_limited",
    [STAT_HALFOPEN_LIMITED] = "halfopen_limited",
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

// Our TC filter's identity on the egress hook. Fixed values let unload find
// and remove exactly our filter without touching anyone else's.
#define TC_HANDLE   1
#define TC_PRIORITY 1

// libbpf print callback that discards everything. Used only around calls
// whose failure is an expected answer, not an error.
static int silent_print(enum libbpf_print_level level, const char *fmt, va_list ap)
{
    (void)level; (void)fmt; (void)ap;
    return 0;
}

static int tc_attach_egress(int ifindex, int prog_fd)
{
    // The hook = the clsact qdisc on this interface, which holds TC BPF
    // programs for ingress and egress. Create it if it doesn't exist yet.
    // An existing clsact (e.g. left by a previous unload) gives -EEXIST,
    // which is fine; libbpf would still log the kernel's "Exclusivity flag
    // on, cannot modify" message, so mute it for this call. Any other error
    // is returned and reported by the caller.
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_EGRESS);
    libbpf_print_fn_t old_print = libbpf_set_print(silent_print);
    int err = bpf_tc_hook_create(&hook);
    libbpf_set_print(old_print);
    if (err && err != -EEXIST)
        return err;

    // No BPF_TC_F_REPLACE flag: fails with -EEXIST if our filter is already
    // there, mirroring XDP_FLAGS_UPDATE_IF_NOEXIST.
    LIBBPF_OPTS(bpf_tc_opts, opts, .handle = TC_HANDLE, .priority = TC_PRIORITY,
                .prog_fd = prog_fd);
    return bpf_tc_attach(&hook, &opts);
}

// Returns the attached prog id (0 if none) via *prog_id; detaches if present.
static int tc_detach_egress(int ifindex, __u32 *prog_id)
{
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_EGRESS);
    LIBBPF_OPTS(bpf_tc_opts, opts, .handle = TC_HANDLE, .priority = TC_PRIORITY);

    *prog_id = 0;
    // Query first: detaching something that isn't there gives errors that
    // vary (no qdisc vs no filter), and we want a clear message instead.
    // "Not attached" comes back as a netlink error (e.g. "Parent Qdisc doesn't
    // exists" when there's no clsact yet), which libbpf would log to stderr.
    // It's an expected answer here, so mute libbpf for this one call.
    libbpf_print_fn_t old_print = libbpf_set_print(silent_print);
    int q = bpf_tc_query(&hook, &opts);
    libbpf_set_print(old_print);
    if (q)
        return 0;                    // nothing of ours attached
    *prog_id = opts.prog_id;

    // Detach requires handle + priority set and prog_fd/prog_id/flags zero.
    LIBBPF_OPTS(bpf_tc_opts, del, .handle = TC_HANDLE, .priority = TC_PRIORITY);
    return bpf_tc_detach(&hook, &del);
}

// Pinned maps live on bpffs, a special in-memory filesystem normally mounted
// at /sys/fs/bpf. Some systems (WSL2 after a restart) leave /sys/fs/bpf as a
// plain, read-only sysfs directory; pinning then fails with a confusing
// "failed to mkdir ...: No such file or directory". Mount it if needed, as
// bpftool does. Returns 0 if bpffs is (now) mounted.
static int ensure_bpffs(void)
{
    struct statfs st;
    if (statfs("/sys/fs/bpf", &st) == 0 && st.f_type == BPF_FS_MAGIC)
        return 0;
    if (mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL)) {
        fprintf(stderr, "bpffs is not mounted at /sys/fs/bpf and mounting it "
                        "failed: %s\nhint: sudo mount -t bpf bpf /sys/fs/bpf\n",
                strerror(errno));
        return -1;
    }
    printf("mounted bpffs at /sys/fs/bpf\n");
    return 0;
}

static int cmd_load(const char *ifname, int debug)
{
    int ifindex = ifindex_of(ifname);
    if (!ifindex)
        return 1;
    if (ensure_bpffs())
        return 1;

    // open: parse the embedded ELF, but create nothing in the kernel yet
    struct xdp_fw *skel = xdp_fw__open();
    if (!skel) {
        fprintf(stderr, "failed to open BPF object: %s\n", strerror(errno));
        return 1;
    }

    // Read-only globals (.rodata) can only be set between open and load:
    // load creates the .rodata map, writes these values, and freezes it.
    skel->rodata->fw_debug = debug ? 1 : 0;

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

    err = tc_attach_egress(ifindex, bpf_program__fd(skel->progs.tc_egress));
    if (err) {
        fprintf(stderr, "failed to attach TC egress program to %s: %s\n",
                ifname, strerror(-err));
        if (err == -EEXIST)
            fprintf(stderr, "a TC filter with our handle/priority already "
                            "exists; run: fw unload %s\n", ifname);
        // Roll back so we don't leave a half-loaded firewall behind.
        bpf_xdp_detach(ifindex, XDP_FLAGS_SKB_MODE, NULL);
        goto fail;
    }

    printf("attached to %s: xdp_fw (ingress, generic XDP), tc_egress (TC egress); "
           "maps pinned in %s\n", ifname, PIN_DIR);
    if (debug)
        printf("debug tracing ON: sudo cat /sys/kernel/debug/tracing/trace_pipe\n");
    // Closing our fds is fine: the interface keeps both programs alive (XDP
    // attachment, TC filter) and the pins keep the maps alive.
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

    __u32 tc_id = 0;
    err = tc_detach_egress(ifindex, &tc_id);
    if (err) {
        fprintf(stderr, "failed to detach TC egress program: %s\n", strerror(-err));
        rc = 1;
    } else if (!tc_id) {
        printf("no TC egress program of ours on %s\n", ifname);
    } else {
        printf("detached TC egress prog id %u\n", tc_id);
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
        printf("detached XDP prog id %u from %s, removed pinned maps\n", prog_id, ifname);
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

// fw stats [--json]
// Text: one "name value" line per counter (read by tests/run.sh).
// JSON: one object on one line, for programs (the dashboard):
//   {"mono_ns": N, "stats": {"non_ipv4": N, "tcp": N, ...}}
// mono_ns is CLOCK_MONOTONIC (the clock bpf_ktime_get_ns() uses), read right
// after the counters, so a reader can compute rates as d(count) / d(mono_ns)
// with this tool's timing instead of its own request timing.
// All counters are read before anything is printed: on an error the output
// is empty, never half a JSON object.
static int cmd_stats(int json)
{
    int fd = open_pinned("stats");
    if (fd < 0)
        return 1;

    __u64 vals[STAT_MAX];
    for (__u32 i = 0; i < STAT_MAX; i++) {
        if (bpf_map_lookup_elem(fd, &i, &vals[i])) {
            fprintf(stderr, "lookup of stat %u failed: %s\n", i, strerror(errno));
            close(fd);
            return 1;
        }
    }
    close(fd);

    if (!json) {
        for (__u32 i = 0; i < STAT_MAX; i++)
            printf("%-17s %llu\n", stat_names[i], (unsigned long long)vals[i]);
        return 0;
    }

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    // Counter names are fixed C identifiers (no quotes or backslashes), so
    // they need no JSON escaping.
    printf("{\"mono_ns\": %llu, \"stats\": {",
           (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec);
    for (__u32 i = 0; i < STAT_MAX; i++)
        printf("%s\"%s\": %llu", i ? ", " : "", stat_names[i], (unsigned long long)vals[i]);
    printf("}}\n");
    return 0;
}

// ---------------------------------------------------------------------------
// Parsing: human text -> map keys/values (network byte order where needed)
// ---------------------------------------------------------------------------

// "10.0.0.0/24" -> {prefixlen=24, addr=0x0a000000 in network order}.
// A bare address ("10.0.0.2") means /32. Host bits beyond the prefix are
// cleared so that 10.0.0.5/24 and 10.0.0.0/24 are stored (and listed) as
// the same rule.
static int parse_cidr(const char *s, struct lpm_v4_key *key)
{
    char buf[32];
    if (strlen(s) >= sizeof(buf)) {
        fprintf(stderr, "invalid CIDR '%s'\n", s);
        return -1;
    }
    strcpy(buf, s);

    unsigned long len = 32;
    char *slash = strchr(buf, '/');
    if (slash) {
        *slash = '\0';
        char *end;
        errno = 0;
        len = strtoul(slash + 1, &end, 10);
        if (errno || end == slash + 1 || *end || len > 32) {
            fprintf(stderr, "invalid prefix length in '%s' (0-32)\n", s);
            return -1;
        }
    }

    struct in_addr a;
    // inet_pton writes the address in NETWORK byte order: exactly the
    // representation the packet (and therefore the trie) uses.
    if (inet_pton(AF_INET, buf, &a) != 1) {
        fprintf(stderr, "invalid IPv4 address '%s'\n", buf);
        return -1;
    }

    // Build the mask in host order (where shifting makes sense), then
    // convert it to network order to apply it to the network-order address.
    // len == 0 is special-cased: shifting a 32-bit value by 32 is undefined.
    __u32 mask = len ? htonl(~0u << (32 - len)) : 0;
    if (a.s_addr & ~mask) {
        char norm[INET_ADDRSTRLEN];
        struct in_addr n = { .s_addr = a.s_addr & mask };
        inet_ntop(AF_INET, &n, norm, sizeof(norm));
        fprintf(stderr, "note: %s has host bits set; using %s/%lu\n", s, norm, len);
    }

    key->prefixlen = (__u32)len;      // host order (kernel reads it natively)
    key->addr      = a.s_addr & mask; // network order
    return 0;
}

static int parse_proto(const char *s, __u8 *proto)
{
    if (!strcmp(s, "tcp")) { *proto = IPPROTO_TCP; return 0; }
    if (!strcmp(s, "udp")) { *proto = IPPROTO_UDP; return 0; }
    fprintf(stderr, "invalid protocol '%s' (tcp|udp)\n", s);
    return -1;
}

static const char *proto_name(__u8 proto)
{
    return proto == IPPROTO_TCP ? "tcp" : proto == IPPROTO_UDP ? "udp" : "?";
}

// "tcp" "22" -> {proto=6, pad=0, dport=htons(22)}
static int parse_port_key(const char *proto_s, const char *port_s, struct port_key *key)
{
    memset(key, 0, sizeof(*key));     // pad (and any future field) = 0
    if (parse_proto(proto_s, &key->proto))
        return -1;

    char *end;
    errno = 0;
    unsigned long port = strtoul(port_s, &end, 10);
    if (errno || end == port_s || *end || port == 0 || port > 65535) {
        fprintf(stderr, "invalid port '%s' (1-65535)\n", port_s);
        return -1;
    }
    key->dport = htons((__u16)port);  // network order, as in tcphdr->dest
    return 0;
}

static int parse_action(const char *s, __u32 *act)
{
    if (!strcmp(s, "drop")) { *act = ACT_DROP; return 0; }
    if (!strcmp(s, "pass")) { *act = ACT_PASS; return 0; }
    fprintf(stderr, "invalid action '%s' (drop|pass)\n", s);
    return -1;
}

static const char *action_name(__u32 act)
{
    return act == ACT_DROP ? "drop" : act == ACT_PASS ? "pass" : "?";
}

// ---------------------------------------------------------------------------
// Rule commands
// ---------------------------------------------------------------------------

static int update_rule(const char *map, const void *key, __u32 act)
{
    int fd = open_pinned(map);
    if (fd < 0)
        return 1;
    // BPF_ANY: insert, or overwrite an existing rule's action.
    int err = bpf_map_update_elem(fd, key, &act, BPF_ANY);
    if (err)
        fprintf(stderr, "failed to update %s: %s\n", map, strerror(errno));
    close(fd);
    return err ? 1 : 0;
}

// fw add src <cidr> <action> | fw add port <proto> <port> <action>
static int cmd_add(int argc, char **argv)
{
    __u32 act;
    if (argc == 3 && !strcmp(argv[0], "src")) {
        struct lpm_v4_key key;
        if (parse_cidr(argv[1], &key) || parse_action(argv[2], &act))
            return 2;
        return update_rule("src_rules", &key, act);
    }
    if (argc == 4 && !strcmp(argv[0], "port")) {
        struct port_key key;
        if (parse_port_key(argv[1], argv[2], &key) || parse_action(argv[3], &act))
            return 2;
        return update_rule("port_rules", &key, act);
    }
    fprintf(stderr, "usage: fw add src <a.b.c.d/len> <drop|pass>\n"
                    "       fw add port <tcp|udp> <port> <drop|pass>\n");
    return 2;
}

// Delete one rule by its exact key. For the LPM trie, delete is an EXACT
// match on (prefixlen, addr), not a longest-prefix lookup: deleting
// 10.0.0.0/24 leaves a 10.0.0.5/32 rule untouched, and deleting 10.0.0.5/32
// when only the /24 exists fails with ENOENT rather than removing the /24.
static int delete_rule(const char *map, const void *key, const char *what)
{
    int fd = open_pinned(map);
    if (fd < 0)
        return 1;
    int rc = 0;
    if (bpf_map_delete_elem(fd, key)) {
        if (errno == ENOENT)
            fprintf(stderr, "no such rule: %s\n", what);
        else
            fprintf(stderr, "failed to delete from %s: %s\n", map, strerror(errno));
        rc = 1;
    } else {
        printf("deleted rule: %s\n", what);
    }
    close(fd);
    return rc;
}

// fw del src <cidr> | fw del port <proto> <port>
static int cmd_del(int argc, char **argv)
{
    char what[64];
    if (argc == 2 && !strcmp(argv[0], "src")) {
        struct lpm_v4_key key;
        if (parse_cidr(argv[1], &key))
            return 2;
        // Describe the NORMALISED key (host bits cleared), i.e. what we
        // actually look for, so "10.0.0.5/24" reports "src 10.0.0.0/24".
        char ip[INET_ADDRSTRLEN];
        struct in_addr a = { .s_addr = key.addr };
        inet_ntop(AF_INET, &a, ip, sizeof(ip));
        snprintf(what, sizeof(what), "src %s/%u", ip, key.prefixlen);
        return delete_rule("src_rules", &key, what);
    }
    if (argc == 3 && !strcmp(argv[0], "port")) {
        struct port_key key;
        if (parse_port_key(argv[1], argv[2], &key))
            return 2;
        snprintf(what, sizeof(what), "port %s %u", proto_name(key.proto), ntohs(key.dport));
        return delete_rule("port_rules", &key, what);
    }
    fprintf(stderr, "usage: fw del src <a.b.c.d/len>\n"
                    "       fw del port <tcp|udp> <port>\n");
    return 2;
}

// The list_* helpers write to `out`: stdout for text, a memory buffer for
// JSON (see cmd_list). In JSON mode each writes one "key": value member.
static int list_src_rules(FILE *out, int json)
{
    int fd = open_pinned("src_rules");
    if (fd < 0)
        return 1;

    fprintf(out, json ? "\"src_rules\": [" : "source rules (longest prefix wins):\n");
    struct lpm_v4_key cur, next;
    void *prev = NULL;                     // NULL = "give me the first key"
    int n = 0, rc = 0;
    while (!bpf_map_get_next_key(fd, prev, &next)) {
        __u32 act;
        if (!bpf_map_lookup_elem(fd, &next, &act)) {
            char ip[INET_ADDRSTRLEN];
            struct in_addr a = { .s_addr = next.addr };
            inet_ntop(AF_INET, &a, ip, sizeof(ip));
            if (json)
                fprintf(out, "%s{\"prefix\": \"%s/%u\", \"action\": \"%s\"}",
                        n ? ", " : "", ip, next.prefixlen, action_name(act));
            else
                fprintf(out, "  %s/%u -> %s\n", ip, next.prefixlen, action_name(act));
            n++;
        }
        cur = next;
        prev = &cur;
    }
    if (errno != ENOENT) {                 // ENOENT = normal end of iteration
        fprintf(stderr, "iteration failed: %s\n", strerror(errno));
        rc = 1;
    }
    if (json)
        fprintf(out, "]");
    else if (!n)
        fprintf(out, "  (none)\n");
    close(fd);
    return rc;
}

static int list_port_rules(FILE *out, int json)
{
    int fd = open_pinned("port_rules");
    if (fd < 0)
        return 1;

    fprintf(out, json ? "\"port_rules\": [" : "port rules (protocol, destination port):\n");
    struct port_key cur, next;
    void *prev = NULL;
    int n = 0, rc = 0;
    while (!bpf_map_get_next_key(fd, prev, &next)) {
        __u32 act;
        if (!bpf_map_lookup_elem(fd, &next, &act)) {
            if (json)
                fprintf(out, "%s{\"proto\": \"%s\", \"port\": %u, \"action\": \"%s\"}",
                        n ? ", " : "", proto_name(next.proto), ntohs(next.dport),
                        action_name(act));
            else
                fprintf(out, "  %s %u -> %s\n", proto_name(next.proto),
                        ntohs(next.dport), action_name(act));
            n++;
        }
        cur = next;
        prev = &cur;
    }
    if (errno != ENOENT) {
        fprintf(stderr, "iteration failed: %s\n", strerror(errno));
        rc = 1;
    }
    if (json)
        fprintf(out, "]");
    else if (!n)
        fprintf(out, "  (none)\n");
    close(fd);
    return rc;
}

// ---------------------------------------------------------------------------
// Runtime settings (`config` map)
// ---------------------------------------------------------------------------

// One row per `fw set` setting. Two kinds:
//  - word settings: words[v] is the word for stored value v (0 or 1), and
//    words[0] is always the safe default (see enum cfg_idx);
//  - numeric settings (numeric = 1): a number in 1..max, "default" (stored
//    as 0 = built-in default `def`), or "off" (CFG_OFF) if allow_off.
struct setting {
    const char *name;
    __u32       idx;
    const char *words[2];
    const char *note[2];        // extra text for `fw list`, per value
    int         numeric;
    __u32       def, max;
    int         allow_off;
    const char *unit;
};

static const struct setting settings[] = {
    { "ipv6",   CFG_IPV6_ALLOW, .words = { "drop", "pass" },
      .note = { "", " (uninspected)" } },
    { "pickup", CFG_CT_LOOSE,   .words = { "strict", "loose" },
      .note = { "", " (mid-stream TCP adopted)" } },
    { "syn-rate",  CFG_SYN_RATE,  .numeric = 1, .def = SYN_RATE_DEFAULT,
      .max = SYN_RATE_MAX,  .allow_off = 1, .unit = " SYN/s per source" },
    { "syn-burst", CFG_SYN_BURST, .numeric = 1, .def = SYN_BURST_DEFAULT,
      .max = SYN_BURST_MAX, .allow_off = 0, .unit = " SYNs" },
    { "halfopen-max", CFG_HALFOPEN_MAX, .numeric = 1, .def = HALFOPEN_DEFAULT,
      .max = HALFOPEN_MAX, .allow_off = 1, .unit = " half-open per source" },
};
#define N_SETTINGS (sizeof(settings) / sizeof(settings[0]))

// Text -> stored value for one setting. Returns 0 on success.
static int parse_setting(const struct setting *st, const char *s, __u32 *val)
{
    if (!st->numeric) {
        if (!strcmp(s, st->words[0])) { *val = 0; return 0; }
        if (!strcmp(s, st->words[1])) { *val = 1; return 0; }
        fprintf(stderr, "invalid value '%s' for %s (%s|%s)\n",
                s, st->name, st->words[0], st->words[1]);
        return -1;
    }
    if (!strcmp(s, "default"))            { *val = 0;       return 0; }
    if (st->allow_off && !strcmp(s, "off")) { *val = CFG_OFF; return 0; }
    char *end;
    errno = 0;
    unsigned long n = strtoul(s, &end, 10);
    if (errno || end == s || *end || n == 0 || n > st->max) {
        fprintf(stderr, "invalid value '%s' for %s (1-%u|default%s)\n",
                s, st->name, st->max, st->allow_off ? "|off" : "");
        return -1;
    }
    *val = (__u32)n;
    return 0;
}

// Stored value -> text, e.g. "100 SYN/s per source (default)".
static void fmt_setting(const struct setting *st, __u32 val, char *buf, size_t n)
{
    if (!st->numeric)
        snprintf(buf, n, "%s%s", val <= 1 ? st->words[val] : "?",
                 val <= 1 ? st->note[val] : "");
    else if (val == CFG_OFF)
        snprintf(buf, n, "off (no limit)");
    else if (val == 0)
        snprintf(buf, n, "%u%s (default)", st->def, st->unit);
    else
        snprintf(buf, n, "%u%s", val, st->unit);
}

static void set_usage(void)
{
    fprintf(stderr, "usage: fw set ipv6 <drop|pass>\n"
                    "       fw set pickup <strict|loose>\n"
                    "       fw set syn-rate <1-%u|default|off>\n"
                    "       fw set syn-burst <1-%u|default>\n"
                    "       fw set halfopen-max <1-%u|default|off>\n",
            SYN_RATE_MAX, SYN_BURST_MAX, HALFOPEN_MAX);
}

// fw set <name> <value>
static int cmd_set(int argc, char **argv)
{
    for (size_t i = 0; argc == 2 && i < N_SETTINGS; i++) {
        const struct setting *st = &settings[i];
        if (strcmp(argv[0], st->name))
            continue;
        __u32 val;
        if (parse_setting(st, argv[1], &val))
            return 2;
        int fd = open_pinned("config");
        if (fd < 0)
            return 1;
        // Array maps always contain every index, so this is an overwrite
        // (BPF_EXIST would work too; BPF_NOEXIST would always fail).
        int err = bpf_map_update_elem(fd, &st->idx, &val, BPF_ANY);
        if (err) {
            fprintf(stderr, "failed to update config: %s\n", strerror(errno));
        } else {
            char txt[64];
            fmt_setting(st, val, txt, sizeof(txt));
            printf("%s: %s\n", st->name, txt);
        }
        close(fd);
        return err ? 1 : 0;
    }
    set_usage();
    return 2;
}

// JSON per setting: {"name": "syn-rate", "value": 100 | "off" | "drop",
// "default": true|false, "text": "100 SYN/s per source (default)"}.
// value = the effective value (built-in default resolved); text = as fw list.
static int list_settings(FILE *out, int json)
{
    int fd = open_pinned("config");
    if (fd < 0)
        return 1;
    fprintf(out, json ? "\"settings\": [" : "settings:\n");
    int rc = 0;
    for (size_t i = 0; i < N_SETTINGS; i++) {
        const struct setting *st = &settings[i];
        __u32 val;
        if (bpf_map_lookup_elem(fd, &st->idx, &val)) {
            fprintf(stderr, "failed to read config %u: %s\n", st->idx, strerror(errno));
            rc = 1;
            continue;
        }
        char txt[64];
        fmt_setting(st, val, txt, sizeof(txt));
        if (!json) {
            fprintf(out, "  %-12s %s\n", st->name, txt);
            continue;
        }
        fprintf(out, "%s{\"name\": \"%s\", \"value\": ", i ? ", " : "", st->name);
        if (!st->numeric)
            fprintf(out, "\"%s\"", val <= 1 ? st->words[val] : "?");
        else if (val == CFG_OFF)
            fprintf(out, "\"off\"");
        else
            fprintf(out, "%u", val ? val : st->def);
        // Strings here are fixed C literals and numbers: no JSON escaping needed.
        fprintf(out, ", \"default\": %s, \"text\": \"%s\"}", val == 0 ? "true" : "false", txt);
    }
    if (json)
        fprintf(out, "]");
    close(fd);
    return rc;
}

// fw list [--json]
// JSON: {"settings": [...], "src_rules": [...], "port_rules": [...]} on one
// line. It is built in memory and printed only if every map read worked, so
// a reader never gets half an object (same rule as fw stats --json).
static int cmd_list(int json)
{
    if (!json) {
        int rc = list_src_rules(stdout, 0);
        rc |= list_port_rules(stdout, 0);
        rc |= list_settings(stdout, 0);
        return rc;
    }
    char *buf = NULL;
    size_t len = 0;
    FILE *m = open_memstream(&buf, &len);
    if (!m) {
        fprintf(stderr, "open_memstream: %s\n", strerror(errno));
        return 1;
    }
    fprintf(m, "{");
    int rc = list_settings(m, 1);
    fprintf(m, ", ");
    rc |= list_src_rules(m, 1);
    fprintf(m, ", ");
    rc |= list_port_rules(m, 1);
    fprintf(m, "}\n");
    fclose(m);                    // finalises buf and len
    if (!rc)
        fwrite(buf, 1, len, stdout);
    free(buf);
    return rc;
}

static const char *const ct_state_names[CT_STATE_MAX] = {
    [CT_NONE]        = "NONE",
    [CT_SYN_SENT]    = "SYN_SENT",
    [CT_SYN_RECV]    = "SYN_RECV",
    [CT_ESTABLISHED] = "ESTABLISHED",
    [CT_FIN_WAIT]    = "FIN_WAIT",
    [CT_CLOSED]      = "CLOSED",
};

static const char *ct_state_name(__u32 packed)
{
    __u32 s = packed & CT_STATE_MASK;
    return s < CT_STATE_MAX ? ct_state_names[s] : "?";
}

// ---------------------------------------------------------------------------
// Connection table
// ---------------------------------------------------------------------------

static void fmt_endpoint(char *buf, size_t n, __u32 addr, __u16 port)
{
    char ip[INET_ADDRSTRLEN];
    struct in_addr a = { .s_addr = addr };
    inet_ntop(AF_INET, &a, ip, sizeof(ip));
    snprintf(buf, n, "%s:%u", ip, ntohs(port));
}

// ---- fw ct --json: a summary, not the table ----
// The table can hold CT_MAX_ENTRIES (65536) connections; sending all of them
// to a dashboard every second would be megabytes per second. Instead fw
// aggregates here and prints one small JSON object:
//   {"mono_ns": N, "capacity": N, "total": N, "expired": N,
//    "by_state": {"SYN_SENT": N, ...},
//    "top_sources": [{"addr": "a.b.c.d", "conns": N, "halfopen": N, "counted": N}, ...]}
// total/by_state/top_sources count live entries only; "expired" = entries
// past their timeout that the kernel hasn't removed yet (lazy expiry).
// A source is the connection's initiator. "halfopen" = its entries in
// SYN_SENT/SYN_RECV; "counted" = those carrying CT_HO_COUNTED, i.e. charged
// against its half-open cap (only connections initiated from outside are).

#define CT_TOP_N 5

struct src_agg {
    __u32 addr;                   // network order
    __u32 conns, halfopen, counted;
    __u8  used;
};

// Open-addressing hash table, linear probing. Sized at 2x the most entries
// the conntrack map can hold, so it is never more than half full.
#define AGG_SLOTS (2 * CT_MAX_ENTRIES)
_Static_assert((AGG_SLOTS & (AGG_SLOTS - 1)) == 0, "AGG_SLOTS must be a power of two");

static struct src_agg *agg_slot(struct src_agg *tab, __u32 addr)
{
    __u32 i = (addr * 2654435761u) & (AGG_SLOTS - 1);   // Knuth's multiplicative hash
    while (tab[i].used && tab[i].addr != addr)
        i = (i + 1) & (AGG_SLOTS - 1);
    tab[i].used = 1;
    tab[i].addr = addr;
    return &tab[i];
}

// Is a ranked before b? More connections first, then more half-open, then
// lower address (so equal sources come out in a stable order).
static int src_before(const struct src_agg *a, const struct src_agg *b)
{
    if (a->conns != b->conns)       return a->conns > b->conns;
    if (a->halfopen != b->halfopen) return a->halfopen > b->halfopen;
    return ntohl(a->addr) < ntohl(b->addr);
}

static int cmd_conntrack_json(void)
{
    int fd = open_pinned("conntrack");
    if (fd < 0)
        return 1;
    struct src_agg *tab = calloc(AGG_SLOTS, sizeof(*tab));
    if (!tab) {
        fprintf(stderr, "out of memory\n");
        close(fd);
        return 1;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    __u64 now = (__u64)ts.tv_sec * 1000000000ull + ts.tv_nsec;

    __u64 by_state[CT_STATE_MAX] = { 0 }, total = 0, expired = 0;
    struct ct_key cur, next;
    void *prev = NULL;
    while (!bpf_map_get_next_key(fd, prev, &next)) {
        struct ct_entry e;
        // An entry can disappear between get_next_key and lookup (expired
        // and deleted by the kernel, or evicted); just skip it.
        if (!bpf_map_lookup_elem(fd, &next, &e)) {
            __u64 idle = now > e.last_seen_ns ? now - e.last_seen_ns : 0;
            if (idle > ct_timeout_s(e.state) * 1000000000ull) {
                expired++;
            } else {
                __u32 st = e.state & CT_STATE_MASK;
                if (st < CT_STATE_MAX)
                    by_state[st]++;
                total++;
                struct src_agg *a = agg_slot(tab, e.orig_is_lo ? next.addr_lo : next.addr_hi);
                a->conns++;
                if (st == CT_SYN_SENT || st == CT_SYN_RECV)
                    a->halfopen++;
                if (e.state & CT_HO_COUNTED)
                    a->counted++;
            }
        }
        cur = next;
        prev = &cur;
    }
    int rc = 0;
    if (errno != ENOENT) {
        fprintf(stderr, "iteration failed: %s\n", strerror(errno));
        rc = 1;
    }
    close(fd);

    // Top N by insertion into a small sorted array: O(slots * N).
    struct src_agg top[CT_TOP_N];
    int ntop = 0;
    for (size_t i = 0; !rc && i < AGG_SLOTS; i++) {
        if (!tab[i].used)
            continue;
        int pos = ntop;
        while (pos > 0 && src_before(&tab[i], &top[pos - 1]))
            pos--;
        if (pos >= CT_TOP_N)
            continue;
        int last = ntop < CT_TOP_N ? ntop : CT_TOP_N - 1;
        memmove(&top[pos + 1], &top[pos], (last - pos) * sizeof(top[0]));
        top[pos] = tab[i];
        if (ntop < CT_TOP_N)
            ntop++;
    }
    free(tab);
    if (rc)
        return rc;

    printf("{\"mono_ns\": %llu, \"capacity\": %u, \"total\": %llu, \"expired\": %llu, \"by_state\": {",
           (unsigned long long)now, CT_MAX_ENTRIES,
           (unsigned long long)total, (unsigned long long)expired);
    for (int s = CT_SYN_SENT; s < CT_STATE_MAX; s++)
        printf("%s\"%s\": %llu", s > CT_SYN_SENT ? ", " : "", ct_state_names[s],
               (unsigned long long)by_state[s]);
    printf("}, \"top_sources\": [");
    for (int i = 0; i < ntop; i++) {
        char ip[INET_ADDRSTRLEN];
        struct in_addr a = { .s_addr = top[i].addr };
        inet_ntop(AF_INET, &a, ip, sizeof(ip));
        printf("%s{\"addr\": \"%s\", \"conns\": %u, \"halfopen\": %u, \"counted\": %u}",
               i ? ", " : "", ip, top[i].conns, top[i].halfopen, top[i].counted);
    }
    printf("]}\n");
    return 0;
}

static int cmd_conntrack(void)
{
    int fd = open_pinned("conntrack");
    if (fd < 0)
        return 1;

    // bpf_ktime_get_ns() in the kernel is CLOCK_MONOTONIC, so ages can be
    // computed against the same clock here.
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    __u64 now = (__u64)ts.tv_sec * 1000000000ull + ts.tv_nsec;

    printf("%-5s %-21s    %-21s %-11s %7s %7s %7s %7s %7s\n",
           "proto", "initiator", "responder", "state", "pkts>", "pkts<",
           "age_s", "idle_s", "ttl_s");
    struct ct_key cur, next;
    void *prev = NULL;
    int n = 0;
    while (!bpf_map_get_next_key(fd, prev, &next)) {
        struct ct_entry e;
        if (!bpf_map_lookup_elem(fd, &next, &e)) {
            char lo[32], hi[32];
            fmt_endpoint(lo, sizeof(lo), next.addr_lo, next.port_lo);
            fmt_endpoint(hi, sizeof(hi), next.addr_hi, next.port_hi);
            const char *ini = e.orig_is_lo ? lo : hi;
            const char *rsp = e.orig_is_lo ? hi : lo;
            // Same timeout function the kernel enforces. Negative TTL =
            // expired but not yet noticed (removed lazily on next packet,
            // or evicted by the LRU).
            double idle = now > e.last_seen_ns ? (now - e.last_seen_ns) / 1e9 : 0;
            double ttl  = (double)ct_timeout_s(e.state) - idle;
            printf("%-5s %-21s -> %-21s %-11s %7llu %7llu %7.1f %7.1f %7.1f%s\n",
                   proto_name(next.proto), ini, rsp, ct_state_name(e.state),
                   (unsigned long long)e.pkts_orig,
                   (unsigned long long)e.pkts_reply,
                   (now - e.created_ns) / 1e9, idle, ttl,
                   ttl < 0 ? " (expired)" : "");
            n++;
        }
        cur = next;
        prev = &cur;
    }
    if (errno != ENOENT)
        fprintf(stderr, "iteration failed: %s\n", strerror(errno));
    printf("%d connection(s)\n", n);
    close(fd);
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage:\n"
            "  %s load <ifname> [--debug]\n"
            "  %s unload <ifname>\n"
            "  %s stats [--json]\n"
            "  %s add src <a.b.c.d/len> <drop|pass>\n"
            "  %s add port <tcp|udp> <port> <drop|pass>\n"
            "  %s del src <a.b.c.d/len>\n"
            "  %s del port <tcp|udp> <port>\n"
            "  %s set ipv6 <drop|pass>\n"
            "  %s set pickup <strict|loose>\n"
            "  %s set syn-rate <N|default|off>\n"
            "  %s set syn-burst <N|default>\n"
            "  %s set halfopen-max <N|default|off>\n"
            "  %s list [--json]\n"
            "  %s conntrack | ct [--json]   (--json: summary by state and top sources)\n",
            prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog);
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "load"))
        return cmd_load(argv[2], 0);
    if (argc == 4 && !strcmp(argv[1], "load") && !strcmp(argv[3], "--debug"))
        return cmd_load(argv[2], 1);
    if (argc == 3 && !strcmp(argv[1], "unload"))
        return cmd_unload(argv[2]);
    if (argc == 2 && !strcmp(argv[1], "stats"))
        return cmd_stats(0);
    if (argc == 3 && !strcmp(argv[1], "stats") && !strcmp(argv[2], "--json"))
        return cmd_stats(1);
    if (argc >= 2 && !strcmp(argv[1], "add"))
        return cmd_add(argc - 2, argv + 2);
    if (argc >= 2 && !strcmp(argv[1], "del"))
        return cmd_del(argc - 2, argv + 2);
    if (argc >= 2 && !strcmp(argv[1], "set"))
        return cmd_set(argc - 2, argv + 2);
    if (argc == 2 && !strcmp(argv[1], "list"))
        return cmd_list(0);
    if (argc == 3 && !strcmp(argv[1], "list") && !strcmp(argv[2], "--json"))
        return cmd_list(1);
    if (argc == 2 && (!strcmp(argv[1], "conntrack") || !strcmp(argv[1], "ct")))
        return cmd_conntrack();
    if (argc == 3 && (!strcmp(argv[1], "conntrack") || !strcmp(argv[1], "ct")) &&
        !strcmp(argv[2], "--json"))
        return cmd_conntrack_json();
    usage(argv[0]);
    return 2;
}
