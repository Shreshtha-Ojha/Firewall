# Milestone 2 — Verifier-safe packet parsing (Ethernet → IPv4 → TCP/UDP)

**Status:** Ethernet, IPv4 and TCP parsing done and tested on veth0.
UDP parsing written by the user (2026-11-29): compiles, **not yet tested**.

## Goal

A firewall decides based on header fields: addresses, protocol, ports. XDP
gives us only raw bytes, so before any rule can exist we need a parser that
extracts those fields **correctly** (no misparsing of unusual packets) and
**provably safely** (the verifier must accept it).

The program only observes in this milestone: it returns `XDP_PASS` for
everything and counts what it saw per protocol.

## Concepts

### Packet layout
A received frame is nested headers, each telling you what comes next:

```
| Ethernet (14 B) | IPv4 (20–60 B) | TCP (20–60 B) or UDP (8 B) | payload |
  h_proto=0x0800 →  protocol=6 (TCP) / 17 (UDP) / 1 (ICMP)
```
- Ethernet's `h_proto` (the *EtherType*) says what's inside: `0x0800` is IPv4,
  `0x86DD` IPv6, `0x0806` ARP.
- IPv4's `protocol` field says which L4 protocol follows.
- IPv4's `ihl` field ("Internet Header Length") is the header length in 4-byte
  words. Minimum 5 (20 bytes); up to 15 (60 bytes) when IP *options* are present.

### Parsing in XDP = pointer casting
`ctx->data` and `ctx->data_end` delimit the packet in memory. To parse, you
cast a pointer to a header struct and advance it:
```c
struct ethhdr *eth = data;          // header 1 starts at the beginning
struct iphdr  *ip  = (void *)(eth + 1);   // header 2 starts right after it
```
`eth + 1` is C pointer arithmetic: it advances by `sizeof(struct ethhdr)` = 14.

### Why the verifier insists on bounds checks
The verifier must prove, for *every possible packet*, that no read goes past
`data_end`. It tracks, per packet pointer, a **proven-safe range**. The only way
to extend that range is an explicit comparison against `data_end`:
```c
if ((void *)(eth + 1) > data_end) goto bail;
// from here on, the verifier knows 14 bytes from eth are readable
```
Reading `eth->h_proto` before this check gets the program rejected with an
error like `invalid access to packet`. Each new header pointer covers a range
not yet proven, so each needs its own check.

### Byte order (endianness)
Network protocols send multi-byte numbers **big-endian** ("network byte
order"); x86 CPUs store them **little-endian**. Port 80 (`0x0050`) is bytes
`00 50` on the wire but would be read by x86 as `0x5000` = 20480.
- `bpf_ntohs()` converts a 16-bit field network→host (for printing/arithmetic).
- `bpf_htons()` converts a constant host→network. For a constant, the compiler
  computes it at compile time, so comparing `eth->h_proto != bpf_htons(ETH_P_IP)`
  costs nothing at runtime.

### `bpf_printk` and the trace pipe
`bpf_printk` writes a formatted line to the kernel trace buffer, readable at
`/sys/kernel/debug/tracing/trace_pipe`. It is for debugging only: it's slow
and a global, shared buffer. The kernel's classic `bpf_trace_printk` takes at
most 3 format arguments; with more (our TCP line has 4), libbpf's `bpf_printk`
macro switches to `bpf_trace_vprintk` (kernel ≥ 5.16).

## Files changed

| File | Change | Why |
|---|---|---|
| `xdp_parse.c` | Created (later renamed `xdp_fw.c` in milestone 3) | The parser |
| `setup_net.sh` | Created | Recreate test network after WSL restart (idempotent; `down` tears it down) |
| `.gitignore` | Created | Ignore `*.o`, `*.skel.h` |

## Code walkthrough

```c
void *data     = (void *)(long)ctx->data;
void *data_end = (void *)(long)ctx->data_end;
```
In the user-visible struct these fields are `__u32`. The verifier rewrites the
loads into real kernel pointers; casting through `long` is the standard idiom
to get a pointer of the right width without compiler warnings.

```c
struct ethhdr *eth = data;
if ((void *)(eth + 1) > data_end) goto malformed;
if (eth->h_proto != bpf_htons(ETH_P_IP)) { count(STAT_NON_IPV4); return XDP_PASS; }
```
Check 14 bytes, then read the EtherType. Non-IPv4 (ARP, IPv6) is passed and
counted — we must not break ARP or the network stops working.

```c
struct iphdr *ip = (void *)(eth + 1);
if ((void *)(ip + 1) > data_end) goto malformed;   // (1)
__u32 ip_hlen = ip->ihl * 4;                         // (2)
if (ip_hlen < sizeof(*ip)) goto malformed;           // (3)
if ((void *)ip + ip_hlen > data_end) goto malformed; // (4)
void *l4 = (void *)ip + ip_hlen;
```
1. The fixed 20-byte part must be proven readable before reading `ihl`.
2. The real header length. `ihl` is a 4-bit field, so the verifier knows
   `ip_hlen` ≤ 60 — that bound is what lets it reason about a *variable*
   pointer offset at all.
3. `ihl < 5` is an invalid packet; without this, `l4` could point *inside* the
   IP header.
4. Options must also be inside the packet.

```c
case IPPROTO_TCP: {
    struct tcphdr *tcp = l4;
    if ((void *)(tcp + 1) > data_end) goto malformed;
```
`tcp + 1` reaches past anything proven so far → new check.

```c
static __always_inline void count(__u32 idx)
```
Small helper inlined into the caller. BPF supports real function calls
(BPF-to-BPF calls), but inlining small helpers is conventional and sidesteps
restrictions on subprograms.

Malformed packets jump to one label that counts them and (for now) passes them.

## Design decisions

| Decision | Alternative | Why |
|---|---|---|
| Honour variable IHL | Assume 20-byte IP header (common in tutorials) | Packets with IP options would be misparsed — an attacker could craft them to make ports read from the wrong offset and bypass port rules |
| Observe only (`XDP_PASS`) | Start dropping immediately | Trust the parser before letting it make decisions |
| Malformed → `XDP_PASS` | `XDP_DROP` | Avoid breaking traffic while developing; dropping malformed packets is the right default for a firewall and will be revisited |
| Count per category in an array map | Only `bpf_printk` | Counters are cheap and can be read any time with `bpftool`; printk is debug-only |
| `goto malformed` | Return at every check | One exit path for all malformed cases, so counting is consistent |

## Problems hit

- No verifier errors occurred in this milestone; the program loaded first time.
- The milestone-1 program (`XDP_DROP` everything) was still attached to veth0
  and had to be detached (`xdpgeneric off`) before testing.

## Known gaps

- **IP fragments.** In a non-first fragment (`frag_off` offset ≠ 0), the bytes
  after the IP header are payload, not a TCP/UDP header. The parser would read
  them as ports. Needs handling before port rules are trusted, and in
  connection tracking (milestone 5).
- **IPv6** is passed without inspection.
- **VLAN tags** (EtherType `0x8100`) aren't unwrapped.

## How to test it

```bash
sudo ./setup_net.sh                                    # if the network is gone
clang -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu -c xdp_fw.c -o xdp_fw.o
sudo ip link set dev veth0 xdpgeneric off
sudo ip link set dev veth0 xdpgeneric obj xdp_fw.o sec xdp

# terminal 1
sudo cat /sys/kernel/debug/tracing/trace_pipe

# terminal 2
ping -c3 10.0.0.2                                      # ICMP counter (key 3) +3
sudo ip netns exec test nc -l 9000 &
echo hi | nc -w1 10.0.0.2 9000                         # TCP lines in trace_pipe
sudo bpftool map dump name stats
```
Expected: `trace_pipe` shows lines like `tcp 10.0.0.2:9000 -> 10.0.0.1:NNNNN`
(the program sees the *replies* coming from the namespace). Key 0 (non-IPv4)
also grows from ARP and IPv6 neighbour discovery.

Stats keys: 0 non-IPv4, 1 TCP, 2 UDP, 3 ICMP, 4 other L4, 5 malformed,
6 dropped (added in milestone 3).

## Your exercise: UDP

**Done (2026-11-29), not yet tested.** The user's implementation:
```c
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
```
It has no `bpf_printk` on purpose (per-packet cost, see README weak point 4)
and no `ct_track`: the conntrack table is TCP-only, and UDP has no SYN to
create entries with, so tracking UDP would be a separate design.

Original exercise text:

In the `IPPROTO_UDP` case: cast `l4` to `struct udphdr *`, bounds-check it,
`count(STAT_UDP)`, and print ports like the TCP case. Test with:
```bash
sudo ip netns exec test nc -ul 9001 &
echo hi | nc -u -w1 10.0.0.2 9001
```
Stretch: remove the bounds check and read the verifier's rejection message.

## Viva / interview questions

1. **Why does every header need its own bounds check?** The verifier tracks a
   proven-readable range per packet pointer; a new header extends past that
   range, so it must be proven with a new comparison against `data_end`.

2. **Why read `ihl` instead of assuming 20 bytes?** IP options make the header
   up to 60 bytes. Assuming 20 misplaces the L4 header, which can let crafted
   packets bypass port rules.

3. **How can the verifier accept `ip + ip_hlen` with a variable `ip_hlen`?**
   It tracks value ranges; `ihl` is 4 bits so `ip_hlen` ∈ [0, 60]. With a
   bounded offset plus the explicit `data_end` check, the access is provable.

4. **Why compare against `bpf_htons(ETH_P_IP)` rather than converting
   `h_proto`?** The constant is converted at compile time; converting the
   field would cost an instruction per packet.

5. **What's network byte order and why does it matter here?** Big-endian.
   Packet fields are big-endian; x86 is little-endian; reading a port without
   conversion gives the wrong number.

6. **Why must the parser pass ARP?** Without ARP, hosts can't resolve MAC
   addresses, so no IPv4 traffic would work at all.

7. **What's the problem with IP fragments?** Only the first fragment carries the
   L4 header; later fragments' bytes after the IP header are payload, so port
   fields read from them are garbage.

8. **Why not use `bpf_printk` for statistics?** It's slow, shared across all
   programs, and meant for debugging; maps are cheap and queryable.

9. **What does `__always_inline` buy you?** No BPF-to-BPF call overhead and no
   subprogram verification rules; the code is pasted into the caller.

10. **What happens if the verifier rejects the program?** The load fails and the
    kernel returns the verifier log describing the instruction and the
    unproven access; nothing is attached.
