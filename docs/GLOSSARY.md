# Glossary

Alphabetical. Plain-English definitions of every term used in this project.

**ACK scan** — Probing with bare TCP ACK packets to learn which ports a
firewall filters; a stateful firewall drops them as belonging to no connection.

**Adoption (conntrack)** — Creating a connection entry from a mid-stream
packet in loose pickup mode, instead of from a SYN. Counted in `ct_adopted`.

**AF_PACKET (raw socket)** — A socket type that sends and receives whole
link-layer frames (Ethernet header included). The kernel adds nothing, so it
can send frames a normal stack never would. Needs root.

**ARP (Address Resolution Protocol)** — How a host finds the MAC (hardware)
address for an IPv4 address on the local network. Must never be blocked by
accident, or IPv4 stops working.

**Atomic operation** — A read-modify-write (like "add 1") that can't be
interrupted halfway by another CPU. `__sync_fetch_and_add` in BPF.

**Backscatter** — The replies a victim sends to spoofed source addresses
(e.g. SYN-ACKs during a SYN flood). They hit innocent third parties, so a lab
flood must spoof addresses that keep the replies local.

**Big-endian / little-endian** — The order bytes of a multi-byte number are
stored in. Big-endian: most significant byte first (used on the network).
Little-endian: least significant first (x86 CPUs).

**bpf() system call** — The single kernel entry point user space uses to load
programs, create maps, and read/write maps.

**BPF / eBPF** — A small virtual instruction set and in-kernel runtime that
runs verified programs at hook points in the kernel. "e" (extended) refers to
the modern version; the names are now used interchangeably.

**BPF ISA versions (`-mcpu=v1/v2/v3`)** — Generations of the BPF
instruction set; v3 adds atomic compare-and-exchange and 32-bit jumps.

**bpf_printk** — Debug helper that writes a line to the kernel trace buffer
(`/sys/kernel/debug/tracing/trace_pipe`). Slow; debugging only.

**BPF_PROG_TEST_RUN** — A `bpf()` command that runs a loaded program on a
buffer you supply and returns its verdict, without any real network. Used
for unit tests and micro-benchmarks.

**bpffs (`/sys/fs/bpf`)** — Special filesystem whose files are references
("pins") to BPF maps, programs or links.

**`BPF_FS_MAGIC` / `statfs()`** — `statfs()` reports which filesystem a
path lives on; bpffs identifies itself with the constant `BPF_FS_MAGIC`.
`fw load` uses this to check that `/sys/fs/bpf` is really mounted as bpffs
(after a WSL restart it may be a plain, read-only directory).

**bpftool** — Official command-line tool to inspect and manipulate BPF
programs and maps.

**BTF (BPF Type Format)** — Compact type information (struct layouts, etc.)
embedded in BPF objects and the kernel (`/sys/kernel/btf/vmlinux`). Lets
loaders and tools understand map key/value types.

**CIDR** — Notation for an address range as `address/prefix-length`:
`10.0.0.0/24` = all addresses sharing the first 24 bits with 10.0.0.0.

**CO-RE (Compile Once, Run Everywhere)** — libbpf technique that uses BTF to
adjust a compiled program's struct field offsets to the running kernel's
layout at load time. (Not used yet.)

**clsact** — A pseudo-qdisc with no queueing that provides TC ingress and
egress hook points for classifiers such as BPF programs.

**Compare-and-swap (CAS)** — Atomic instruction that writes a new value only
if the location still holds an expected old value; the basis of lock-free
updates. `__sync_val_compare_and_swap` in BPF (ISA v3).

**Condition variable** — A lock plus a way for threads to sleep until
another thread signals that shared data changed (`threading.Condition`:
`wait_for(predicate)`, `notify_all()`). The dashboard's SSE threads sleep on
one until the poller stores a new snapshot.

**Colour-vision deficiency (CVD)** — Reduced ability to tell some colours
apart (about 1 in 12 men; red-green is most common). Chart colours are
checked by simulating it, and identity never relies on colour alone.

**connlimit** — An iptables match that counts a source's current connections
(nftables: `ct count`). Used in the benchmark as the counterpart of this
firewall's half-open cap.

**Conntrack (connection tracking)** — Remembering the state of each network
connection so later packets can be judged by the connection they belong to.
(Milestone 5.)

**5-tuple** — (source IP, source port, destination IP, destination port,
protocol): what identifies a connection.

**Counter vs rate** — A counter only grows (total events since the map was
created); a rate is its change per second, computed from two snapshots:
Δcount / Δtime.

**Counter-delta test** — Snapshot the counters, send known packets, snapshot
again and check the differences. Shows which code path handled the packets.

**Dead-code elimination (verifier)** — When a branch condition is a known
constant (e.g. a frozen `.rodata` value), the verifier only explores the
reachable side and removes the unreachable instructions before JIT.

**Default allow / default deny** — What a firewall does with a packet that
matches no rule: pass it (allow) or drop it (deny).

**ELF section** — A named region inside a compiled object file. BPF loaders
use section names (`xdp`, `.maps`, `license`) to find programs and maps.

**EventSource** — The browser's built-in SSE client:
`new EventSource("/events")`, with an `onmessage` callback per message;
reconnects automatically.

**Ephemeral port** — The random high port (e.g. 40000–60999) the OS picks for
the client side of a connection. Replies to a client come back *to* its
ephemeral port, which is why destination-port rules don't block them.

**EtherType** — 16-bit Ethernet header field (`h_proto`) naming the payload
protocol: `0x0800` IPv4, `0x86DD` IPv6, `0x0806` ARP.

**Fail closed / fail open** — What a security system does when configuration
is missing or something unexpected happens: deny (closed) or allow (open).
The firewall's `config` map is designed so its zero default fails closed.

**Fragment (IP fragment)** — A piece of an IP packet that was split because it
was too big for a link. Only the first fragment (offset 0) carries the TCP/UDP
header; `frag_off` holds 3 flag bits and a 13-bit offset.

**Exact match** — A lookup that only succeeds when every key byte equals a
stored key (hash maps), as opposed to prefix/range matching.

**Freeze (`BPF_MAP_FREEZE`)** — Makes a map permanently read-only from user
space. libbpf freezes `.rodata` after load, which is what lets the verifier
treat its values as constants.

**GCRA (Generic Cell Rate Algorithm)** — A token bucket stored as one
timestamp, the theoretical arrival time. Allows a burst of *b* and a rate of
*r* per second; updatable with a single compare-and-swap.

**Generic XDP (xdpgeneric / SKB mode)** — XDP run by the kernel after the
`sk_buff` is created. Works everywhere; slower than native.

**Global variable (BPF)** — A C global in a BPF program, stored in an internal
map per section (`.bss`, `.data`, `.rodata`). User space accesses it through
the skeleton (`skel->rodata->name`); `const volatile` makes it a
load-time setting.

**Half-open connection** — A TCP connection whose handshake started (SYN
seen) but never completed. SYN floods create huge numbers of them.

**hashlimit** — An iptables match that keeps one rate limit per source address
(or other key). Counterpart of this firewall's per-source SYN rate limit.

**Hero figure** — The single most important number on a dashboard, shown
large (here: drops per second).

**Hash map (`BPF_MAP_TYPE_HASH`)** — Map storing arbitrary keys with O(1)
average lookup; only inserted keys use memory.

**Helper function** — A kernel function a BPF program may call
(e.g. `bpf_map_lookup_elem`). The set available depends on program type.

**Hook point** — A place in the kernel where a BPF program can be attached and
run (XDP, TC, kprobes, ...).

**hping3** — A command-line packet crafter: sends TCP/UDP/ICMP packets with
chosen flags (`-S` SYN, `-A` ACK, `-2` UDP, `-1` ICMP). Used to test
individual firewall paths and, later, to generate floods.

**Internal map** — A map libbpf creates automatically for a BPF object's
global data sections (`.rodata`, `.data`, `.bss`), named `<object>.<section>`.

**Host bits** — The bits of an address after the CIDR prefix; they identify
a host within the network and are ignored by prefix matching.

**IHL (Internet Header Length)** — 4-bit IPv4 field: header length in 32-bit
words (5–15 → 20–60 bytes).

**Ingress / egress** — Incoming / outgoing traffic on an interface. XDP only
handles ingress.

**Internet checksum** — The 16-bit one's-complement sum used by IPv4, TCP
and UDP headers to detect corruption (RFC 1071).

**iptables** — The classic Linux firewall tool. Rules form lists walked from the
top. Today usually a front end that stores its rules in nftables.

**IPv6** — The successor to IPv4: 128-bit addresses (`fd00::1`), a fixed
40-byte base header and optional extension headers chained before TCP/UDP.
EtherType `0x86DD`. Not parsed by this firewall; dropped by default.

**JSON (JavaScript Object Notation)** — A text format for structured data
(`{"name": value, ...}`), readable by every language. `fw stats --json`
emits it so programs don't have to parse the human-oriented text output.

**JIT (Just-In-Time compilation)** — Translating BPF bytecode to native machine
code at load time for speed.

**bpf_link** — A kernel object representing an attachment; detached
automatically when its last reference (fd or pin) goes away.

**Leak (counter leak)** — An increment whose matching decrement never
happens, so the counter drifts upwards. LRU eviction causes these for the
half-open counter; a time-based reset heals them.

**LRU hash (`BPF_MAP_TYPE_LRU_HASH`)** — Hash map that evicts the least
recently used entry when full, instead of failing the insert.

**libbpf** — The standard C library for loading BPF objects, creating maps and
attaching programs.

**LPM trie / Longest-prefix match** — A map (`BPF_MAP_TYPE_LPM_TRIE`) storing
prefixes; a lookup returns the most specific stored prefix containing the key.

**Lifecycle (open / load / attach)** — libbpf's three phases: parse the
object, create it in the kernel (verifier runs), connect it to a hook.

**Listen backlog** — The `backlog` argument of `listen()`: the maximum number
of connections waiting on a listening socket. Bounds both the SYN queue
(half-open) and the accept queue (completed, not yet `accept()`ed). Capped
by `net.core.somaxconn`.

**Linear probing (open addressing)** — A hash-table scheme where every
entry lives in one array; on a collision, try the next slot. Simple and
fast while the table is well below full.

**Lock-free** — Concurrency technique where threads never block on a lock;
conflicts are detected (e.g. by CAS failing) and retried.

**Lazy expiry** — Removing a timed-out entry only when something next looks
it up, instead of scanning for dead entries.

**Map (BPF map)** — Kernel-managed key/value storage shared between BPF
programs and user space.

**Neighbour table (ARP cache)** — The kernel's IP-to-MAC table
(`ip neigh`). An entry being resolved holds outgoing packets in a small
queue; if resolution fails (FAILED), those packets are dropped and an ICMP
host-unreachable is reported to the sender, which for a half-open TCP
connection deletes it. A `nud permanent` entry is set by hand and never
re-resolved.

**NAT (Network Address Translation)** — A router rewriting many private
addresses to one public address. To a server, all those users look like one
source IP, which matters for per-source limits.

**Native XDP (driver mode)** — XDP run inside the NIC driver before any
`sk_buff` allocation. Fastest mode; not available on WSL2.

**NDP (Neighbour Discovery Protocol)** — IPv6's replacement for ARP: finds
neighbours' MAC addresses using ICMPv6 messages. Dropping IPv6 drops NDP too.

**Netfilter / iptables / nftables** — The traditional Linux firewall framework
and its two rule tools. They run later in the stack than XDP; our benchmark
baseline.

**Network byte order** — Big-endian; the byte order of numbers in packet
headers. Convert with `ntohs`/`htons` (16-bit), `ntohl`/`htonl` (32-bit).

**Network namespace (netns)** — An isolated copy of the network stack with its
own interfaces and routes. Used to simulate a second machine.

**Netlink** — Linux's socket-based interface for configuring networking;
used by `ip` and `bpf_xdp_attach` to attach XDP programs.

**nftables** — The successor of iptables (command `nft`), with built-in sets and
maps, so one rule can match thousands of addresses with one lookup.

**Normalised key** — A flow key built so both directions of a connection
produce identical bytes (e.g. smaller endpoint always first).

**`nstat`** — Prints the kernel's network SNMP counters (e.g.
`TcpExtSyncookiesSent`, `TcpExtListenDrops`). `nstat -saz NAME` shows the
absolute value without updating nstat's history file.

**Padding (struct padding)** — Unnamed bytes a compiler inserts between
struct fields for alignment. Their contents are unspecified, which breaks
map-key matching and trips the verifier's uninitialised-memory check.

**Pinning** — Creating a bpffs file that holds a reference to a BPF object,
keeping it alive and findable by path (`bpf_obj_get`).

**Per-CPU map** — Map variant where each CPU has its own copy of each value,
avoiding contention; user space sums the copies.

**Prefix length** — Number of leading address bits a CIDR rule fixes (`/24`).

**Monotonic clock (`CLOCK_MONOTONIC`)** — Time since boot that never jumps
backwards; what `bpf_ktime_get_ns()` returns.

**Proven peer** — A remote address for which the kernel has cached TCP
metrics (an RTT) from an earlier connection. With SYN cookies off and the SYN
queue ¾ full, the kernel still accepts SYNs from proven peers and drops all
others. Controlled by `net.ipv4.tcp_no_metrics_save`.

**Qdisc (queueing discipline)** — The TC component attached to an interface
that decides how packets are queued and scheduled.

**Rate limiting** — Capping how many events (packets, SYNs, requests) are
allowed per unit of time, usually per source.

**raw table** — The iptables table processed before connection tracking; the
cheapest place in iptables to drop a packet.

**RCU (Read-Copy-Update)** — Kernel synchronisation scheme where updates
publish a new copy and free the old one only after current readers finish, so
readers never block or see half-written data.

**softirq** — "Software interrupt": deferred kernel work, notably receive
packet processing (including generic XDP and the TCP stack). Its CPU time
(`/proc/stat`, 7th field) is a rough measure of how much a flood costs the
victim.

**`ss`** — Socket statistics tool (modern `netstat`). `ss -Hnt state syn-recv
'sport = :9000'` lists the half-open connections of a listener.

**Server-Sent Events (SSE)** — Server-to-browser push over plain HTTP: a
`text/event-stream` response that never ends, one `data: ...` line plus a
blank line per message. One-way; simpler than WebSockets.

**Spoofing (IP address spoofing)** — Sending packets with a forged source
address. Replies go to the forged address, so the sender can't complete a
handshake, but can still flood.

**SYN / SYN-ACK / ACK (three-way handshake)** — The three TCP packets that
open a connection. A SYN without ACK is the only packet that starts one.

**`sched_cls` / TC BPF program** — BPF program type attached to the TC layer
(`SEC("tc")`); runs on ingress or egress with a `struct __sk_buff` context and
returns `TC_ACT_*` codes.

**Skeleton (libbpf skeleton)** — Header generated by `bpftool gen skeleton`
that embeds a BPF object and gives typed access to its maps and programs.

**sk_buff (skb)** — The kernel's per-packet data structure for the regular
network stack. Allocating it is a major per-packet cost that native XDP avoids.

**Non-linear skb** — An `sk_buff` whose data is split between the linear
buffer and extra pages; BPF direct access only covers the linear part.

**Strict / loose pickup** — Whether conntrack adopts connections it first sees
mid-stream (loose) or only ones it saw start with a SYN (strict).

**Stateless / stateful firewall** — Stateless judges each packet alone;
stateful also uses remembered connection state.

**SYN cookies** — Linux's built-in SYN-flood defence
(`net.ipv4.tcp_syncookies`, on by default): when the SYN queue is full, the
server stores nothing and encodes the connection's parameters in the
SYN-ACK's sequence number; the client's ACK brings it back. Costs one
SYN-ACK per flood SYN and limits TCP options.

**SYN flood** — A denial-of-service attack sending many TCP SYNs that are never
completed, using up the target's memory for half-open connections.

**SYN queue (request queue)** — Per-listener queue of half-open connections
(`SYN_RECV` request sockets) waiting for the client's final ACK. Size bounded
by the listen backlog; entries live until the SYN-ACK retries run out
(`tcp_synack_retries`, ~63 s by default). A SYN flood tries to fill it.

**Tail merging** — A compiler optimisation: when several code paths end
with identical instructions, emit them once and jump there. Clang merges the
`syn_limited` and `halfopen_limited` trace calls this way.

**TCP state machine** — The sequence of states a TCP connection moves
through (handshake, established, closing), driven by SYN/ACK/FIN/RST flags.

**TC (traffic control)** — Linux's layer for classifying, queueing and
shaping packets on ingress and egress; hosts TC BPF programs.

**tcpdump** — Captures and prints packets on an interface. In generic XDP,
receive-side capture happens after the XDP program, so packets XDP dropped
are invisible to tcpdump on that interface.

**TCX** — Newer (kernel 6.6+) `bpf_link`-based way to attach TC BPF programs.

**Token bucket** — A rate-limiting model: a bucket holds up to *b* tokens,
refilled at *r* per second; each event takes a token; an empty bucket means
drop.

**Trace pipe (tracefs)** — `/sys/kernel/debug/tracing/trace_pipe`: a
kernel file that streams `bpf_printk` output. Reading it consumes the lines.

**ULA (Unique Local Address)** — IPv6 private addresses (`fc00::/7`, in
practice `fd00::/8`), the equivalent of IPv4's 10.0.0.0/8. Used on the test
network: `fd00::1`, `fd00::2`.

**Verifier log** — The verifier's step-by-step trace of a rejected program,
printed by libbpf on load failure. The last lines say which instruction was
rejected and why.

**veth pair** — Two virtual Ethernet interfaces connected like a cable.

**Verifier** — The kernel component that statically proves a BPF program is
safe (bounded, memory-safe, uses only allowed helpers) before it can load.

**WebSocket** — A two-way, message-based protocol that starts as HTTP and
then "upgrades" the connection. More powerful than SSE; not needed when only
the server sends.

**XDP (eXpress Data Path)** — The earliest hook in the receive path; a BPF
program there returns a verdict for each packet.

**XDP actions** — Program return values: `XDP_PASS`, `XDP_DROP`, `XDP_TX`,
`XDP_REDIRECT`, `XDP_ABORTED`.
