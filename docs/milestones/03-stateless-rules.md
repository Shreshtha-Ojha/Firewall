# Milestone 3 — Stateless rules in BPF maps

**Status:** in progress.
- Step 1 — exact source-IP blocklist (hash map): done, later replaced by step 2.
- Step 2 — CIDR source rules (LPM trie): done, tested.
- Step 3 — protocol + destination-port rules (hash map), malformed → DROP,
  non-first fragments skip L4: done for TCP (tested). UDP port rules now
  wired in via the milestone 2 exercise (tested: `udp 9001 drop` drops,
  9002 passes).

## Goal

Turn the parser into a firewall: decide `XDP_PASS` / `XDP_DROP` per packet
based on rules, and let those rules **change at runtime** without recompiling
or reloading the program.

"Stateless" means each packet is judged on its own headers alone, with no
memory of earlier packets. (Stateful tracking is milestone 5.)

## Concepts

### Separating mechanism from policy
- **Mechanism** (parse → look up → act) is compiled into the BPF program.
- **Policy** (which addresses/ports to block) lives in **maps**.

User space writes the map; the next packet sees the new rule. For hash and
LPM-trie maps, an update links in a new element and the old one is freed only
after in-flight readers finish (RCU), so a lookup sees either the old rule or
the new one, never a half-written one. (Array maps update values in place,
which is not atomic for multi-word values.)

### Hash map vs array map
An array map is indexed by `0..N-1`. Indexing by an IPv4 address would need
2³² slots. `BPF_MAP_TYPE_HASH` stores only inserted keys with O(1) average
lookup, like `std::unordered_map`.

### CIDR and longest-prefix match
CIDR notation `10.0.0.0/24` means "addresses whose first 24 bits equal those of
10.0.0.0", i.e. 10.0.0.0–10.0.0.255. A hash can only match exact keys, so a
range would need one entry per address.

**Longest-prefix match (LPM)** — the algorithm routers use for routing tables —
stores prefixes in a binary trie keyed on address bits. Looking up an address
returns the **most specific** stored prefix containing it. Cost: O(prefix
length) ≤ 32 steps for IPv4.

Most-specific-wins gives exceptions for free:
```
10.0.0.0/24 → DROP
10.0.0.5/32 → PASS    # 10.0.0.5 matches both; /32 is longer → PASS
```

### Exact-match port rules and struct padding
Port rules are keyed by (protocol, destination port) — an exact match, so a
hash map. The key is a struct, which raises a C subtlety: compilers may insert
invisible **padding bytes** between fields to align them, and C does not
guarantee their contents. The map hashes *all* key bytes, so garbage padding
means lookups silently miss; and the verifier rejects passing possibly
uninitialised stack bytes to a helper (`invalid indirect read from stack`).
Declaring the padding as a named field (`__u8 pad`) makes it a real member,
which a designated initialiser is guaranteed to zero.

### Why malformed packets must now be dropped
Once drop rules exist, "malformed → PASS" is a bypass: a packet whose IP header
says TCP but which is too short to hold a TCP header never reaches the port
check. No legitimate packet is shorter than its own headers, so malformed
packets are dropped.

### IP fragments
Large IP packets may be split into fragments. Only the first (offset 0)
contains the TCP/UDP header; later ones carry payload at that position, so
"ports" read from them are garbage. Non-first fragments are passed without L4
inspection; the first fragment is filtered normally, and if it's dropped the
receiver can't reassemble the packet. (Overlapping/tiny-fragment attacks are a
known weakness of stateless fragment handling; conntrack/reassembly would be
needed to fully close them.)

### Byte order inside map keys and values
The map stores raw bytes. Our key mixes orders deliberately:
- `prefixlen` is a normal integer → host (little-endian on x86).
- `addr` is copied straight from the packet → network (big-endian), which is
  also what the trie requires, since it matches from the most significant bit.
- The value (action) is a normal integer → host order.

So `10.0.0.0/24 → DROP` as raw bytes is:
```
key   18 00 00 00  0a 00 00 00     (24 LE, then 10.0.0.0 BE)
value 01 00 00 00                  (1 LE)
```

## Files changed

| File | Change | Why |
|---|---|---|
| `xdp_parse.c` → `xdp_fw.c` | Renamed | The program is now the firewall, not just a parser |
| `xdp_fw.c` | Added `enum action`, `STAT_DROPPED`, rule map, rule check after IPv4 parsing | Decision logic |
| `xdp_fw.c` | Step 1 map `src_blocklist` (hash) replaced in step 2 by `src_rules` (LPM trie) | CIDR support |
| `xdp_fw.c` | Step 3: `struct port_key`, `port_rules` hash map, `port_rule_drops()` helper, TCP port check | Protocol/port rules |
| `xdp_fw.c` | Step 3: malformed → `XDP_DROP`; `STAT_FRAGMENT` + non-first-fragment bypass of L4 | Close rule bypasses |
| `xdp_fw.c` | Entry function renamed `xdp_parse` → `xdp_fw` | Consistency (no effect on loading, which uses `sec xdp`) |

## Code walkthrough

```c
struct lpm_v4_key {
    __u32 prefixlen;
    __u32 addr;
};
```
The kernel requires LPM keys to start with a `__u32 prefixlen` followed by the
data bytes. (The uapi has `struct bpf_lpm_trie_key` with a flexible array; a
custom struct with a fixed-size `addr` is the common, clearer pattern.)

```c
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __type(key, struct lpm_v4_key);
    __type(value, __u32);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} src_rules SEC(".maps");
```
`BPF_F_NO_PREALLOC` is **mandatory** for LPM tries: they allocate nodes on
demand, and map creation fails without the flag. This is a load-time error,
not a compile-time one.

```c
struct lpm_v4_key key = {
    .prefixlen = 32,
    .addr      = ip->saddr,
};
__u32 *act = bpf_map_lookup_elem(&src_rules, &key);
if (act && *act == ACT_DROP) {
    count(STAT_DROPPED);
    return XDP_DROP;
}
```
- Lookup with `prefixlen = 32`: "find the best stored prefix for this full
  address". The lookup prefixlen is an upper bound on match length.
- The key is built on the **stack**, fully initialised. The verifier rejects
  passing uninitialised stack bytes to a helper; once keys have padding
  between fields, it must be zeroed explicitly (e.g. `__builtin_memset`).
- A packet pointer (`&ip->saddr`) would also be accepted as a key for a plain
  hash map, since it's bounds-checked packet memory. A stack copy is still the
  usual idiom and is required here anyway, because the key needs `prefixlen`
  in front of the address.
- NULL check on `act` is mandatory (no matching prefix → NULL).
- The rule check runs **before L4 parsing**: an address rule doesn't need
  ports, so dropped packets cost as few instructions as possible.

### Step 3: port rules

```c
struct port_key {
    __u8  proto;
    __u8  pad;      // always 0
    __u16 dport;    // network byte order
};
```
4 bytes, no hidden padding. `dport` stays in network order (copied straight
from `tcp->dest`), so no per-packet byte swap.

```c
static __always_inline int port_rule_drops(__u8 proto, __u16 dport)
{
    struct port_key key = { .proto = proto, .pad = 0, .dport = dport };
    __u32 *act = bpf_map_lookup_elem(&port_rules, &key);
    return act && *act == ACT_DROP;
}
```
Shared by TCP and UDP so both protocols apply rules identically.

```c
if (ip->frag_off & bpf_htons(IP_FRAG_OFFSET)) { count(STAT_FRAGMENT); return XDP_PASS; }
```
`frag_off` packs 3 flag bits and a 13-bit offset; masking with `0x1FFF`
(converted to network order at compile time) tests "offset ≠ 0". The kernel's
`IP_OFFSET` is in a non-uapi header, hence our own define.

## Design decisions

| Decision | Alternative | Why |
|---|---|---|
| Rules in maps | Constants compiled in | Runtime changes without reload |
| Default allow (no match → pass) | Default deny | Safer while developing; default-deny is a later option |
| Key in network byte order | Convert to host order | No per-packet conversion; matches LPM's bit order requirement |
| LPM trie replaces hash map | Keep both (hash for exact, trie for ranges) | A /32 prefix *is* an exact match; two maps = two lookups and unclear precedence. Cost: trie walk ≤ 32 steps vs O(1) hash — to be measured in milestone 9 |
| Check before L4 parsing | Check after full parse | Earlier drop = fewer instructions under attack |
| Port rules: separate hash keyed (proto, dport) | One combined 5-tuple ACL table | Exact match → O(1) hash; general multi-field classification (ranges/wildcards in several dimensions) is a much harder problem, not needed yet |
| Rule combination: DROP from either table drops; src PASS is only an exception to a src DROP | src PASS = allowlist that skips port rules | Least surprising: an exception to a subnet block shouldn't silently disable port rules |
| Explicit `pad` field in `port_key` | Rely on compiler layout / memset | Makes the zero-padding requirement visible and robust to field reordering |
| Malformed → DROP | Keep PASS | PASS would let truncated packets bypass port rules |
| Non-first fragments → PASS, uninspected | Drop all fragments / reassemble | Dropping breaks legitimate fragmented traffic; reassembly in XDP is impractical. First fragment still filtered |

## Problems hit

- No load or verifier errors in steps 1–2.
- Step 3: no load or verifier errors; tested TCP dport drop and rule removal on veth0.
- A code comment initially claimed map keys *must* be on the stack; that's
  wrong for plain hash maps (bounds-checked packet pointers are accepted) and
  was corrected before commit.

## How to test it

```bash
clang -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu -c xdp_fw.c -o xdp_fw.o
sudo ip link set dev veth0 xdpgeneric off
sudo ip link set dev veth0 xdpgeneric obj xdp_fw.o sec xdp

# drop 10.0.0.0/24
sudo bpftool map update name src_rules key hex 18 00 00 00 0a 00 00 00 value hex 01 00 00 00
ping -c2 -W1 10.0.0.2          # expected: 100% packet loss

# exception 10.0.0.2/32 -> PASS
sudo bpftool map update name src_rules key hex 20 00 00 00 0a 00 00 02 value hex 00 00 00 00
ping -c2 10.0.0.2              # expected: replies

sudo bpftool map delete name src_rules key hex 20 00 00 00 0a 00 00 02
ping -c2 -W1 10.0.0.2          # expected: 100% loss again
sudo bpftool map dump name stats   # key 6 (dropped) counts the drops
```
Why does blocking 10.0.0.2 break a ping *from* the host? XDP is on veth0's
ingress: the echo request leaves fine, but the reply (source 10.0.0.2) is
dropped on arrival.

### Step 3: port rules

```bash
# host: listen on TCP 9000; netns: connect to it
nc -l 9000 &
sudo ip netns exec test sh -c 'echo hi | nc -w2 10.0.0.1 9000'   # expected: "hi" printed by the listener

# drop TCP dport 9000      key = proto 06, pad 00, port 9000 = 0x2328 (network order)
sudo bpftool map update name port_rules key hex 06 00 23 28 value hex 01 00 00 00
nc -l 9000 &
sudo ip netns exec test sh -c 'echo hi | nc -w2 10.0.0.1 9000'   # expected: nothing; SYN dropped
sudo bpftool map dump name stats                                    # key 6 (dropped) increased

sudo bpftool map delete name port_rules key hex 06 00 23 28
```
Note the direction: port rules match the **destination** port of packets
arriving on veth0, i.e. connections *from* the namespace *to* the host.

## Viva / interview questions

1. **Why store rules in maps instead of in the program?** Maps can be updated
   from user space at runtime; the program never needs recompiling/reloading.

2. **Why can't a hash map implement `10.0.0.0/24`?** It only matches exact
   keys; a range would need an entry per address.

3. **What does an LPM trie lookup return?** The value of the longest stored
   prefix that contains the lookup address.

4. **How do you express "block a subnet except one host"?** /24 → DROP plus
   /32 → PASS; the longer prefix wins.

5. **Why is `BPF_F_NO_PREALLOC` required?** LPM tries allocate nodes
   dynamically; the kernel refuses to create one in preallocated mode.

6. **Why is `addr` in network order but `prefixlen` in host order?** `addr` is
   matched bit-by-bit from the most significant bit, so it must be big-endian
   (conveniently, it's copied straight from the packet); `prefixlen` is just an
   integer the kernel reads natively.

7. **What's the cost of an LPM lookup vs a hash lookup?** Hash: O(1) average.
   LPM: O(W) where W ≤ 32 for IPv4, plus pointer chasing through trie nodes.

8. **Why check rules before parsing L4?** IP rules don't need L4 fields;
   dropping earlier means fewer instructions per dropped packet.

9. **Why must the stack key be fully initialised?** The verifier rejects
   passing uninitialised stack memory to helpers (it could leak kernel stack
   data and makes the lookup nondeterministic).

10. **What does "stateless" mean, and what can't it do?** Each packet is judged
    alone. It can't express "allow replies to connections I started" — that
    needs connection tracking.

11. **Why does `struct port_key` have an explicit `pad` field?** The map
    hashes every key byte and the verifier rejects uninitialised stack bytes;
    a named field is guaranteed zeroed by the initialiser, hidden padding isn't.

12. **Why must malformed packets be dropped once rules exist?** A packet
    claiming TCP but too short for a TCP header would otherwise skip the port
    check entirely.

13. **How are IP fragments handled, and what's the weakness?** Non-first
    fragments are passed uninspected; the first fragment is filtered.
    Overlapping-fragment tricks can still confuse a stateless filter.
