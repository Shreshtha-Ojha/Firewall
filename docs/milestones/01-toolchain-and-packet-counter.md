# Milestone 1 — Toolchain and first XDP packet counter

> Written retroactively (2026-11-28): this milestone was completed before the
> documentation rule existed, so the "Problems hit" section only records what
> was observed afterwards.

## Goal

Prove the whole pipeline works end to end before writing any firewall logic:

1. C source compiles to eBPF bytecode with clang.
2. The kernel's verifier accepts the program.
3. The program attaches to a network interface and runs on every packet.
4. A value written by the program (a counter) can be read from user space.

Every later milestone is a variation of these four steps, so getting them
working on a trivial program isolates toolchain problems from logic problems.

## Concepts

### What eBPF is
eBPF ("extended Berkeley Packet Filter") lets you run small programs **inside
the Linux kernel** without writing a kernel module. You write C, clang compiles
it to bytecode for a simple virtual CPU (the BPF instruction set), and the
kernel loads it. On load, the kernel:

1. **Verifies** it — statically proves it can't crash the kernel, read memory
   it shouldn't, or loop forever. If the proof fails, the load is rejected.
2. **JIT-compiles** it to native machine code, so it runs at near-native speed.

Because of the verifier, a buggy eBPF program is rejected at load time instead
of crashing the machine — the key difference from a kernel module.

### What XDP is
XDP ("eXpress Data Path") is a **hook point**: a place in the kernel where an
eBPF program can be attached. The XDP hook is the earliest point in the
receive path — right when the network driver hands over a packet. The program
returns a verdict:

| Return value | Meaning |
|---|---|
| `XDP_PASS` | Continue into the normal kernel network stack |
| `XDP_DROP` | Discard the packet immediately |
| `XDP_TX` | Bounce it back out the same interface |
| `XDP_REDIRECT` | Send it to another interface / CPU / socket |
| `XDP_ABORTED` | Drop and signal an error (for debugging) |

XDP only sees **incoming** (ingress) packets on the interface it's attached to.

### Native vs generic XDP
- **Native (driver) mode**: runs inside the NIC driver *before* the kernel
  allocates an `sk_buff` (the kernel's per-packet bookkeeping structure). This
  is where XDP's big speed advantage comes from.
- **Generic mode** (`xdpgeneric`): runs later, after the `sk_buff` already
  exists. Works on any interface, but is slower. WSL2's virtual interfaces only
  support generic mode, so all development happens in generic mode and final
  benchmarks must run on native Linux.

### BPF maps
A BPF program has no global mutable state of its own that survives between
runs, and user space can't read its variables. **Maps** solve both: they are
kernel-managed key/value stores that both BPF programs and user space can
read and write. Milestone 1 uses the simplest one: `BPF_MAP_TYPE_ARRAY`,
a fixed-size array indexed by `0..max_entries-1`, preallocated and
zero-initialised.

### veth pairs and network namespaces
A **network namespace** is an isolated copy of the network stack (its own
interfaces, routes, firewall). A **veth pair** is a virtual cable: whatever
goes in one end comes out the other. Putting one end in a namespace gives a
two-"machine" test network on one computer:

```
host (default netns)            netns "test"
veth0 10.0.0.1/24  <--------->  veth1 10.0.0.2/24
```

## Files changed

| File | Change | Why |
|---|---|---|
| `xdp_count.c` | Created | Minimal XDP program: count every packet in an array map |
| `setup_net.sh` | Created (at repo init) | The veth/netns setup is lost on every WSL restart |
| `.gitignore` | Created | Don't commit compiled `.o` files |

## Code walkthrough (`xdp_count.c`)

```c
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} pkt_count SEC(".maps");
```
This is the **BTF-style map definition**. The `__uint`/`__type` macros (from
`bpf_helpers.h`) don't create real fields; they encode the map's properties as
type information that the loader (libbpf) reads to create the map. Placing it
in the `.maps` ELF section is how the loader finds it.

```c
SEC("xdp")
int count_packets(struct xdp_md *ctx)
```
`SEC("xdp")` puts the function in an ELF section named `xdp`. The loader uses
section names to know the program type. `struct xdp_md` is the packet context.

```c
__u64 *count = bpf_map_lookup_elem(&pkt_count, &key);
if (count)
    __sync_fetch_and_add(count, 1);
```
- `bpf_map_lookup_elem` returns a **pointer into the map's memory**, or NULL.
- The `if (count)` check is **mandatory**: the verifier tracks that the return
  value may be NULL and rejects any dereference that isn't guarded — even for
  an array where key 0 always exists.
- `__sync_fetch_and_add` compiles to an atomic BPF instruction. Needed because
  the same program runs concurrently on several CPUs, all hitting the same slot.

```c
return XDP_DROP;
```
The program drops every packet. See "Problems hit".

```c
char LICENSE[] SEC("license") = "GPL";
```
Some kernel helpers (including `bpf_trace_printk`, used later) are only
available to GPL-compatible programs. The kernel reads this section at load.

## Design decisions

- **Array map, not hash**: one fixed slot; arrays are the cheapest lookup.
- **Shared counter with atomic add, not a per-CPU array**: simplest correct
  option. A `BPF_MAP_TYPE_PERCPU_ARRAY` avoids cross-CPU contention and is
  what high-rate counters should eventually use (revisit for benchmarks).

## Problems hit

- The return statement is `XDP_DROP` while its comment says "let the packet
  continue normally". `XDP_DROP` discards packets; `XDP_PASS` continues them.
  While this program was attached, all traffic arriving on veth0 was dropped.
  It was replaced on veth0 by the milestone 2 program. (The file is kept as-is
  as a historical artefact.)

## How to test it

```bash
sudo ./setup_net.sh
clang -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu -c xdp_count.c -o xdp_count.o
sudo ip link set dev veth0 xdpgeneric obj xdp_count.o sec xdp
ping -c3 -W1 10.0.0.2                 # fails: replies are dropped on veth0
sudo bpftool map dump name pkt_count  # value increases with each packet
sudo ip link set dev veth0 xdpgeneric off
```
`ip link show veth0` shows `xdpgeneric` and `prog/xdp id N` while attached.

## Viva / interview questions

1. **What does the verifier guarantee, and why is it needed?**
   That the program terminates, only accesses memory it's allowed to (with
   proven bounds), doesn't use uninitialised values, and only calls permitted
   helpers. It's needed because the code runs in kernel mode — a bad memory
   access would crash or compromise the whole machine.

2. **Why must you NULL-check the result of `bpf_map_lookup_elem` even for an
   array?** The helper's return type is "pointer to map value or NULL"; the
   verifier reasons about types, not about which keys exist, so every path
   must handle NULL.

3. **Difference between native and generic XDP?** Native runs in the driver
   before `sk_buff` allocation (fast); generic runs after (portable, slower).

4. **Why is `__sync_fetch_and_add` used instead of `(*count)++`?** Multiple
   CPUs run the program concurrently; a non-atomic read-modify-write loses
   increments.

5. **What's a better counter design at high packet rates?** A per-CPU array:
   each CPU increments its own copy without contention; user space sums them.

6. **How does user space find and read the map?** The loader creates it in the
   kernel; tools such as `bpftool map dump name pkt_count` look it up by name
   and read it through the `bpf()` system call.

7. **What does `SEC("xdp")` do?** Places the function in an ELF section whose
   name tells the loader the program type (XDP).

8. **Why does the program need a license section?** GPL-only helpers are
   refused to programs that don't declare a GPL-compatible license.

9. **Which packets does an XDP program on veth0 see?** Only packets received
   (ingress) on veth0 — i.e. those sent from the `test` namespace via veth1.

10. **Why use a network namespace for testing?** It gives an isolated second
    network stack on one machine, so traffic really crosses an interface
    without needing a second computer.
