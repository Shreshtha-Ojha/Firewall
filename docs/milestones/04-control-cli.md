# Milestone 4 — User-space control tool (`fw`)

**Status:** in progress.
- Step 1 — build system, shared header, `fw load` / `fw unload` / `fw stats`: done, tested on veth0.
- Step 2 — `fw add` / `fw list`: done, tested on veth0. `fw del`: exercise (TODO in `fw.c`).

## Goal

Replace `ip link … xdpgeneric obj …` and hand-typed `bpftool` hex with one
tool that loads the firewall, manages rules in human terms
(`10.0.0.0/24`, `tcp 22`) and reads statistics. It's also the base for the
dashboard (milestone 7), which needs programmatic access to the maps.

## Concepts

### The two halves of an eBPF application
- **Kernel side**: the BPF program and its maps (`xdp_fw.c`).
- **User side**: a normal process that loads the program, attaches it, and
  reads/writes maps through the `bpf()` system call — usually via **libbpf**.

### Object lifetime and references
Kernel BPF objects (programs, maps) are reference counted. References come
from: open file descriptors, a program using a map, an attachment (an
interface holding a program), and **pins**. When the count hits zero, the
object is freed.

After `fw load` exits, its fds close, but:
- the interface still references the program → program stays;
- the program references its maps → maps stay;
- but no *other* process could find those maps — unless they're pinned.

### Pinning and bpffs
`/sys/fs/bpf` is a special filesystem (**bpffs**). Pinning creates a file
there that *is* a reference to a BPF object. Any process with permission can
`bpf_obj_get("/sys/fs/bpf/xdp_fw/stats")` to get an fd to that same map.
Deleting the file (`unlink`) drops that reference. Directory permissions on
bpffs (mode 700 here) mean only root can access the maps.

### libbpf skeletons
`bpftool gen skeleton xdp_fw.o > xdp_fw.skel.h` generates a header that:
- embeds the entire compiled BPF object as a byte array;
- defines `struct xdp_fw` with typed fields `skel->maps.stats`,
  `skel->progs.xdp_fw`, …;
- provides `xdp_fw__open()`, `__load()`, `__destroy()`.

The lifecycle is split deliberately:
1. **open** — parse the ELF; nothing exists in the kernel yet. This is the
   window to tweak settings (pin paths, map sizes).
2. **load** — create maps, run the verifier, JIT the program.
3. **attach** — connect it to a hook (here: `bpf_xdp_attach` on an interface).

### Attachment modes and flags
`bpf_xdp_attach(ifindex, prog_fd, flags, opts)` attaches via netlink, the same
mechanism `ip link` uses. Flags used:
- `XDP_FLAGS_SKB_MODE` — generic XDP.
- `XDP_FLAGS_UPDATE_IF_NOEXIST` — fail with `EBUSY` instead of replacing an
  already attached program.

### Translating at the edge (step 2)
The BPF program works purely in packet format (network byte order, protocol
numbers). Humans type `10.0.0.0/24` and `tcp 22`. The CLI converts **once**,
when the rule is written, so the per-packet path never converts anything.
- `inet_pton(AF_INET, "10.0.0.0", &a)` yields the address already in network
  order — exactly the LPM key's `addr`. Adding `htonl` would be a bug.
- A port parsed with `strtoul` is a host integer, so it *does* need `htons`.

### Iterating a map
Maps have no "dump everything" call. `bpf_map_get_next_key(fd, prev, &next)`
returns the key after `prev` (`prev = NULL` → first key) and fails with
`ENOENT` at the end. Works on hash maps and LPM tries. If the map is modified
during the walk, a hash map may restart from the beginning (duplicates are
possible) — acceptable for a listing.

## Files changed

| File | Change | Why |
|---|---|---|
| `fw_common.h` | Created: `enum stat_idx`, `enum action`, `struct lpm_v4_key`, `struct port_key` | Single source of truth for map layouts used by both sides |
| `xdp_fw.c` | Removed those definitions, `#include "fw_common.h"` | No duplicated layouts |
| `Makefile` | Created: `xdp_fw.o` → `xdp_fw.skel.h` → `fw` | Three-stage build; skeleton must be regenerated whenever the BPF code changes |
| `fw.c` | Created: `load`, `unload`, `stats` | The control tool |
| `.gitignore` | Added `fw` | Build output |
| `fw.c` (step 2) | `parse_cidr`, `parse_port_key`, `parse_action`; `add`, `list`; `del` stub | Rule management in human terms |

## Code walkthrough (`fw.c`)

```c
struct xdp_fw *skel = xdp_fw__open();
for (size_t i = 0; i < N_MAPS; i++) {
    struct bpf_map *map = bpf_object__find_map_by_name(skel->obj, map_names[i]);
    pin_path(path, sizeof(path), map_names[i]);
    bpf_map__set_pin_path(map, path);
}
int err = xdp_fw__load(skel);
```
Pin paths must be set **between open and load**. At load, for each map, libbpf
checks the path: if a pinned map exists there and is compatible (same type,
key/value size, max entries, flags), it is **reused**; otherwise a new map is
created and pinned. libbpf creates missing parent directories.
Consequence: if you change a map definition (e.g. add a stat) while old pins
exist, load fails as incompatible — `fw unload` first.

Only the maps in `map_names` get pin paths (looked up with
`bpf_object__find_map_by_name`): the object also contains the internal map
`xdp_fw.rodata`, which must not be pinned (see Problems hit).

```c
__u32 flags = XDP_FLAGS_SKB_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST;
err = bpf_xdp_attach(ifindex, bpf_program__fd(skel->progs.xdp_fw), flags, NULL);
```
libbpf 1.x functions return negative errno values directly, hence
`strerror(-err)`.

```c
xdp_fw__destroy(skel);   // on success too
```
Closes our fds and frees user-space memory. It does **not** detach: a netlink
XDP attachment isn't owned by the process (unlike a `bpf_link`).

```c
bpf_xdp_detach(ifindex, XDP_FLAGS_SKB_MODE, NULL);
unlink(PIN_DIR "/<map>");
```
Unload detaches whatever generic-mode program is on the interface, then
removes the pins — the last references — so the maps and their rules are freed.

```c
int fd = bpf_obj_get(path);
bpf_map_lookup_elem(fd, &i, &val);
```
`fw stats` is a separate process: it finds the map via its pin. Note the
user-space `bpf_map_lookup_elem` *copies* the value out (returns 0/−1),
unlike the kernel-side helper which returns a pointer.

```c
static const char *const stat_names[STAT_MAX] = { [STAT_TCP] = "tcp", ... };
```
Designated array initialisers keyed by the shared enum, so names can't drift
out of order with the indices.

### Step 2: parsing and rule commands

```c
__u32 mask = len ? htonl(~0u << (32 - len)) : 0;
key->prefixlen = (__u32)len;
key->addr      = a.s_addr & mask;
```
- The mask is built in **host order**, where "the top `len` bits" is a simple
  shift, then converted to network order to match `a.s_addr`.
- `len == 0` is special-cased: shifting a 32-bit value by 32 is undefined
  behaviour in C (on x86 it'd leave the value unchanged → mask all ones).
- Host bits are cleared and a note printed, so `10.0.0.5/24` is stored as
  `10.0.0.0/24`. The trie only compares the first `len` bits, so both match the
  same packets, but un-normalised keys would list confusingly.
- `prefixlen` stays host order; `addr` network order (see milestone 3).

```c
memset(key, 0, sizeof(*key));
...
key->dport = htons((__u16)port);
```
`memset` guarantees `pad` (and any field added later) is zero, so the bytes
match what the XDP program builds with its designated initialiser.

```c
int err = bpf_map_update_elem(fd, key, &act, BPF_ANY);
```
`BPF_ANY` = insert or overwrite. (`BPF_NOEXIST` would fail on an existing
key; `BPF_EXIST` only updates existing keys.)

```c
void *prev = NULL;
while (!bpf_map_get_next_key(fd, prev, &next)) {
    ...
    cur = next;
    prev = &cur;
}
if (errno != ENOENT) /* real error */;
```
`prev` starts as NULL ("first key"), then points at a copy of the last key
returned. (The kernel copies `prev` in before writing `next`, so one buffer
would also work; two make the "previous vs next" roles explicit.)

## Design decisions

| Decision | Alternative | Why |
|---|---|---|
| libbpf skeleton | `bpf_object__open_file("xdp_fw.o")` | Self-contained binary, typed accessors, no runtime path to the `.o` |
| Shared `fw_common.h` | Duplicate structs in each file | Layout mismatches make lookups silently miss |
| Pin paths set in user space | `__uint(pinning, LIBBPF_PIN_BY_NAME)` in map definitions | Keeps BPF code independent of the loader |
| Netlink attach (`bpf_xdp_attach`) | `bpf_link` (`bpf_program__attach_xdp`) | A link is detached when its last fd closes, so the loader would need to stay running or pin the link; netlink attach persists, matching `ip link` behaviour |
| `UPDATE_IF_NOEXIST` | Silently replace | Don't clobber another program by accident |
| CLI normalises CIDR host bits | Store as typed / reject | Same matching either way; normalising keeps `list` truthful and avoids "duplicate-looking" rules. Reject would be stricter but unfriendly |
| Ports 1–65535 only | Allow 0 | Port 0 is reserved and never a valid destination |
| `BPF_ANY` on add | `BPF_NOEXIST` + separate "replace" | Re-adding a rule with a new action is the common intent |
| `unload` deletes pinned maps (rules lost) | Keep rules across unload/load | Simple, predictable "clean slate"; persistence can be added later |

## Problems hit

### `fw load` failed: `couldn't retrieve pinned map '/sys/fs/bpf/xdp_fw/xdp_fw.rodata': Operation not permitted`
Full output also included `error reusing pinned map`, `failed to create:
Operation not permitted(-1)` and a hint to raise `ulimit -l`.

**Cause.** BPF programs have no ordinary data segment, so libbpf turns the
object's `.rodata` / `.data` / `.bss` sections into hidden one-element array
maps (**internal maps**) named `<object>.<section>`. Ours has `.rodata`
(23 bytes: the `bpf_printk` format string). The first version of `fw load`
iterated *all* maps with `bpf_object__for_each_map` and set a pin path on each,
including `xdp_fw.rodata`. bpffs reserves names containing `.` and returns
`EPERM` for them, so libbpf's lookup of the would-be pin failed and the whole
load was aborted before any map was created.

The `ulimit -l` hint is a red herring: libbpf prints it on any `EPERM` as root,
because kernels before 5.11 charged map memory to the locked-memory limit.

**Fix.** Pin only the firewall's own maps, looked up by name from the
`map_names` list (now shared by `load` and `unload`). Internal maps are only
used by the program, so they don't need pins.

**Lesson.** A BPF object contains more maps than you define. Check with
`llvm-objdump -h xdp_fw.o` (look for `.rodata`, `.data`, `.bss`) or
`bpftool map list` after loading.

### `fw unload` claimed to detach when nothing was attached
`bpf_xdp_detach` returns success when there's nothing to remove. `unload` now
queries the attached program id first (`bpf_xdp_query_id`) and reports
accurately.

- First version printed "is the firewall loaded?" for every `bpf_obj_get`
  failure, including `EACCES` when run without sudo. Hints are now chosen by
  errno.

## How to test it

```bash
make
sudo ip link set dev veth0 xdpgeneric off      # remove the ip-loaded program
sudo ./fw load veth0
ip link show veth0                             # xdpgeneric, prog/xdp id N
ls /sys/fs/bpf/xdp_fw                          # (sudo) stats src_rules port_rules
ping -c3 10.0.0.2
sudo ./fw stats                                # icmp 3, ...
sudo ./fw load veth0                           # expected: refused, already attached
sudo ./fw unload veth0
ip link show veth0                             # no xdpgeneric
```

### Step 2: rules via `fw`

```bash
sudo ./fw load veth0
sudo ./fw add src 10.0.0.5/24 drop     # note: host bits set; using 10.0.0.0/24
sudo ./fw add src 10.0.0.2 pass        # bare address = /32
sudo ./fw add port tcp 9000 drop
sudo ./fw list
# source rules (longest prefix wins):
#   10.0.0.0/24 -> drop
#   10.0.0.2/32 -> pass
# port rules (protocol, destination port):
#   tcp 9000 -> drop
ping -c2 10.0.0.2                      # replies (the /32 pass wins)
sudo bpftool map dump name port_rules  # raw bytes: key 06 00 23 28 — identical to milestone 3
```
Order of the listed source rules is the trie's internal order, not insertion
order.

## Viva / interview questions

1. **Why are maps pinned?** So separate processes can find the same map by
   path, and so maps persist independently of any process.

2. **What keeps the program alive after `fw load` exits?** The interface's
   attachment holds a reference to it.

3. **What's the difference between `open` and `load` in libbpf?** Open parses
   the object in user space; load creates kernel objects and runs the
   verifier. Settings like pin paths must be applied in between.

4. **What happens if you load when an incompatible pinned map exists?** libbpf
   refuses to reuse it and the load fails; unpin first.

5. **Why share a header between kernel and user code?** Both must agree on
   byte-exact key/value layouts.

6. **Difference between kernel- and user-space `bpf_map_lookup_elem`?** Kernel:
   returns a pointer into the map (or NULL). User: copies the value into your
   buffer and returns 0 or −1/errno.

7. **What is a skeleton and what does it embed?** A generated header embedding
   the BPF ELF plus typed accessors and lifecycle functions.

8. **Netlink attach vs `bpf_link`?** Netlink attachments persist until
   explicitly removed; a link is tied to fd/pin lifetime and can't be
   replaced by another program without the link owner.

9. **Why `XDP_FLAGS_UPDATE_IF_NOEXIST`?** To fail rather than silently replace
   an existing XDP program.

10. **Who can read the firewall's maps, and why?** Root: bpffs pins are files
    with permissions (dir mode 700), and `bpf()` map access needs privileges.

11. **Your object defines three maps but `bpftool map list` shows four. Why?**
    libbpf creates internal maps for global data sections; `.rodata` holds the
    `bpf_printk` format strings.

12. **Why does `fw` not call `htonl` on the result of `inet_pton`?** It's
    already in network byte order; converting again would reverse it on x86.

13. **Why special-case prefix length 0 when building the mask?** `x << 32` on a
    32-bit type is undefined behaviour in C.

14. **How do you list all entries of a BPF map?** Walk keys with
    `bpf_map_get_next_key` starting from NULL until `ENOENT`, looking each up.

15. **What rule gives default-deny with this design?** `fw add src 0.0.0.0/0
    drop` — every address matches /0, and any longer prefix overrides it.
