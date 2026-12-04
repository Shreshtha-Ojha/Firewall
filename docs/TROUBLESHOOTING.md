# Troubleshooting and debugging guide

_Current as of milestone 6 step 2 (per-source half-open cap).
**First thing to run when something seems broken: `sudo tests/run.sh`.** It
checks every path below and prints the counters that moved when a check
fails (see section 10). Update this file whenever a new error
is hit or a new component is added._

This guide is organised by **symptom**: find what you see, then follow the
"check" commands to confirm the cause before applying the fix. Section 1 is a
triage checklist that captures the whole system state in one go; run it
first and paste its output when asking for help.

Contents
1. [Triage: capture the full state](#1-triage-capture-the-full-state)
2. [Where can a packet die? (the decision path)](#2-where-can-a-packet-die-the-decision-path)
3. [Reading the counters](#3-reading-the-counters)
4. [Build errors](#4-build-errors)
5. [Load / attach errors](#5-load--attach-errors)
6. [Runtime: traffic behaves wrongly](#6-runtime-traffic-behaves-wrongly)
7. [CLI (`fw`) errors](#7-cli-fw-errors)
8. [Debugging techniques](#8-debugging-techniques)
9. [Full manual reset](#9-full-manual-reset)
10. [When `tests/run.sh` fails](#10-when-testsrunsh-fails)

---

## 1. Triage: capture the full state

```bash
# Is the test network there? (lost on every WSL restart)
ip -br addr show veth0
sudo ip netns exec test ip -br addr show veth1

# What is attached to veth0?
ip link show veth0                              # look for "xdpgeneric ... prog/xdp id N"
sudo tc filter show dev veth0 egress            # look for "tc_egress ... direct-action"

# Which BPF programs and maps exist?
sudo bpftool prog show name xdp_fw
sudo bpftool prog show name tc_egress
sudo ls -l /sys/fs/bpf/xdp_fw                   # stats src_rules port_rules conntrack config

# What does the firewall think?
sudo ./fw stats
sudo ./fw list
sudo ./fw ct
```

Healthy output looks like this:
- `veth0` is `UP` with `10.0.0.1/24`; `veth1` (in netns) with `10.0.0.2/24`.
- `ip link` shows exactly **one** `xdpgeneric` program and its id matches
  `bpftool prog show name xdp_fw`.
- `tc filter show` lists one filter, `pref 1 ... handle 0x1 tc_egress`.
- All five pinned maps exist.

Anything missing here is the problem; go to section 5.

---

## 2. Where can a packet die? (the decision path)

Every **inbound** packet on veth0 goes through `xdp_fw` (in `xdp_fw.c`) in
this order. Each exit is labelled with the counter it bumps, so the counters
tell you which exit a packet took.

```mermaid
flowchart TD
    A[packet arrives on veth0] --> B{Ethernet + IPv4 parse}
    B -- too short / ihl<5 --> M[DROP<br/>malformed++]
    B -- IPv6 --> V6{fw set ipv6 pass?}
    V6 -- no, default --> D6[DROP<br/>non_ipv4++ ipv6_dropped++]
    V6 -- yes --> N6[PASS uninspected<br/>non_ipv4++]
    B -- other non-IPv4, e.g. ARP --> N[PASS<br/>non_ipv4++]
    B -- ok --> C{src_rules LPM lookup<br/>on source IP}
    C -- longest match = drop --> D1[DROP<br/>dropped++]
    C -- no match / pass --> F{later fragment?}
    F -- yes --> FP[PASS<br/>fragment++]
    F -- no --> P{ip->protocol}
    P -- ICMP --> I[PASS<br/>icmp++]
    P -- other --> O[PASS<br/>other_l4++]
    P -- UDP --> U{UDP header fits?}
    U -- no --> M
    U -- yes, udp++ --> UR{port_rules udp dport = drop?}
    UR -- yes --> D2[DROP<br/>dropped++]
    UR -- no --> UP[PASS]
    P -- TCP --> T{TCP header fits?}
    T -- no --> M
    T -- yes, tcp++ --> TR{port_rules tcp dport = drop?}
    TR -- yes --> D3[DROP<br/>dropped++]
    TR -- no --> SL{SYN w/o ACK and source<br/>over syn-rate / syn-burst?}
    SL -- yes --> SLD[DROP<br/>syn_limited++]
    SL -- no --> CT{ct_track:<br/>live entry, or SYN without ACK?}
    CT -- new SYN, source holds<br/>halfopen-max half-open --> HOD[DROP<br/>halfopen_limited++]
    CT -- no, but loose pickup<br/>and ACK w/o SYN/RST --> AD[PASS, adopted<br/>ct_adopted++]
    CT -- no --> X[DROP<br/>ct_invalid++]
    CT -- yes --> TP[PASS]
```

Notes that matter when debugging:
- **`tcp` and `udp` are counted before the port rule.** A TCP packet dropped by
  a port rule or by conntrack is counted in `tcp` *and* in `dropped` /
  `ct_invalid`. A packet dropped by a **source** rule is counted only in
  `dropped`: it never reaches the protocol switch.
- **Total drops = `dropped` + `malformed` + `ct_invalid` + `ipv6_dropped` + `syn_limited` + `halfopen_limited`.**
- **Outbound** packets (the host sending) are never dropped. `tc_egress` only
  records them in `conntrack`. If something the host *sends* disappears,
  the firewall is not the cause.
- Port rules match the **destination** port of **inbound** packets only.
  `fw add port tcp 9000 drop` blocks connections *to* the host's port 9000.
  It does not block the host connecting *out* to some server's port 9000:
  the replies from that server have destination port = the host's random
  (ephemeral) port.

---

## 3. Reading the counters

`sudo ./fw stats` prints the `stats` array map. Every counter only grows
until `fw unload` (which deletes the map).

| Counter | Bumped in `xdp_fw.c` when | If it's rising unexpectedly |
|---|---|---|
| `non_ipv4` | EtherType ≠ IPv4 (ARP, IPv6, ...), passed or dropped | Normal: ARP and IPv6 neighbour discovery run constantly |
| `tcp` | Valid TCP header (before rules) | Just volume; not a problem by itself |
| `udp` | Valid UDP header (before rules) | Same |
| `icmp` | Protocol 1 (`ping`) | Same. No rule type matches ICMP yet, only source rules |
| `other_l4` | Any other IP protocol | Unusual on the test network; check with tcpdump |
| `malformed` | Header shorter than it must be, `ihl < 5` | Hand-crafted packets with bad headers, or a parser bug. Real stacks never send these |
| `dropped` | A **source** or **port** rule said drop | Check `fw list`; a broad source rule such as `0.0.0.0/0 drop` blocks everything |
| `fragment` | Non-first IP fragment (passed, no L4 check) | Large UDP datagrams (> MTU) get fragmented; normal |
| `ct_new` | A conntrack entry was created (XDP or TC) | One per connection. Climbing fast with few real connections = SYN flood (milestone 6) |
| `ct_invalid` | Inbound TCP with no live entry and not a bare SYN | See [6.2](#62-tcp-connections-hang-or-get-reset-ct_invalid-rises) |
| `ct_expired` | An entry idle past its timeout was deleted by this lookup (counted only when the delete succeeded) | Normal over time. High right after long idle periods |
| `syn_limited` | A new-connection SYN exceeded its source's rate (`syn-rate`, `syn-burst`) | Under attack: working as intended. Otherwise a legitimate client opening many connections (load test, crawler, many users behind one NAT address): see 6.9 |
| `halfopen_limited` | A new-connection SYN from a source already holding `halfopen-max` half-open connections | Under a (slow) SYN flood: working. Otherwise see 6.10 |
| `ct_adopted` | Loose pickup created an entry from a mid-stream ACK | Only moves after `fw set pickup loose`. Rising steadily while loose = ACK-scan probes are getting in; switch back to `strict` |
| `ipv6_dropped` | IPv6 frame dropped by the IPv6 policy (default drop) | Expected: the kernel sends IPv6 neighbour/router discovery by itself. If IPv6 *should* work, `fw set ipv6 pass` |

**Technique: diff the counters around one action.** Run `fw stats`, do *one*
thing (one `nc`, one `hping3 -c 1`), run `fw stats` again. The counters that
moved tell you exactly which exit in section 2 the packets took:
```bash
sudo ./fw stats > /tmp/before; <your one test>; sudo ./fw stats | diff /tmp/before - 
```

---

## 4. Build errors

### `fatal error: 'asm/types.h' file not found`
**Cause:** clang targeting BPF doesn't search the multiarch include directory
where Debian/Ubuntu keep `asm/`.
**Fix:** the Makefile passes `-I/usr/include/x86_64-linux-gnu`; if you compile
by hand, add it. Use `make`, not a hand-typed clang command.

### `bpftool: command not found` (while building the skeleton)
**Cause:** bpftool was built from source and isn't on root's / your `PATH`.
**Check:** `which bpftool`. **Fix:** `make BPFTOOL=/path/to/bpftool`.

### Errors about `__sync_val_compare_and_swap` / atomics, or the program is rejected for an unknown instruction
**Cause:** compare-and-swap needs BPF ISA v3 (`-mcpu=v3`) and kernel ≥ 5.12.
**Check:** `grep mcpu Makefile`. **Note:** `llvm-objdump -d xdp_fw.o` shows
`<unknown>` for v3 atomics by default; use `llvm-objdump -d --mcpu=v3 xdp_fw.o`
to see `cmpxchg32_32`. That is a display issue, not a build failure.

### `static assertion failed: "ct_key layout"` (or another layout)
**Cause:** a struct in `fw_common.h` was changed and the compiler inserted
hidden padding. Kernel and user space would then disagree about key bytes and
lookups would silently miss.
**Fix:** reorder fields from largest to smallest or add explicit `pad`
fields until the size matches, then update the `_Static_assert` on purpose.

### `fw` behaves like old code after editing `xdp_fw.c`
**Cause:** the BPF object is **embedded** in `fw` via `xdp_fw.skel.h`.
Editing `xdp_fw.c` changes nothing until `fw` is rebuilt.
**Fix:** `make` (it rebuilds `xdp_fw.o` → skeleton → `fw`), then
`fw unload` + `fw load`: the running program is the one loaded last time.

---

## 5. Load / attach errors

### `unknown interface 'veth0'`
**Cause:** WSL restarted; the veth pair and netns are gone.
**Fix:** `sudo ./setup_net.sh`.

### `cannot open /sys/fs/bpf/xdp_fw/...: Permission denied` / `Operation not permitted`
**Cause:** not root. Every `bpf()` map access and bpffs read needs root.
**Fix:** `sudo ./fw ...`.

### `cannot open /sys/fs/bpf/xdp_fw/stats: No such file or directory`
**Cause:** the firewall isn't loaded (or was unloaded, which deletes the pins).
**Fix:** `sudo ./fw load veth0`.

**Only one map missing** (e.g. `cannot open .../config` while `fw stats`
works): the running firewall was loaded by an *older* `fw` that didn't have
that map yet. Reload with the new binary: `fw unload veth0` + `fw load veth0`.

### `libbpf: failed to mkdir /sys/fs/bpf/xdp_fw/<map>: No such file or directory`
Followed by `failed to auto-pin` and `failed to load BPF program: No such
file or directory`.
**Cause:** bpffs isn't mounted at `/sys/fs/bpf` (seen after a WSL restart);
the directory is then a read-only sysfs stub where nothing can be created.
Check: `mount | grep bpf` prints nothing.
**Fix:** since 2026-12-01 `fw load` mounts it automatically ("mounted bpffs at
/sys/fs/bpf"). By hand: `sudo mount -t bpf bpf /sys/fs/bpf`.

### `fw load` fails with a libbpf message about reusing a pinned map (parameter / definition mismatch)
**Cause:** the map definition changed (e.g. `STAT_MAX` grew when new counters
were added), but the old map is still pinned. libbpf refuses to reuse a pin
whose size or type differs from the new definition.
**Fix:** `sudo ./fw unload veth0` (removes the pins), then `fw load` again.
**Rule of thumb:** after changing anything in `fw_common.h`, always unload
before loading.

### `couldn't retrieve pinned map '.../xdp_fw.rodata': Operation not permitted`
**Cause:** libbpf-internal maps (`.rodata`, from `bpf_printk` strings) were
being pinned; bpffs rejects names containing `.`. Fixed in milestone 4 by
pinning only the names in `map_names[]`.
**If it comes back:** a new map was probably pinned by iterating all maps.
Pin by name only. (The `ulimit -l` hint libbpf prints with it is a red
herring on kernels ≥ 5.11.)

### `an XDP program is already attached; run: fw unload veth0`
**Cause:** `UPDATE_IF_NOEXIST`: we refuse to replace someone else's program,
or our own from a previous load.
**Check:** `ip link show veth0`. **Fix:** `sudo ./fw unload veth0`. If the
program wasn't loaded by `fw` (e.g. an `ip link ... xdpgeneric obj` from
milestones 1–3): `sudo ip link set dev veth0 xdpgeneric off`.

### `a TC filter with our handle/priority already exists`
**Cause:** a TC egress filter with handle 1 / priority 1 is left over (crash,
or manual `tc` experiments). `fw load` rolls back the XDP attach in this case.
**Fix:** `sudo ./fw unload veth0`, or by hand:
`sudo tc filter del dev veth0 egress pref 1`.

### `failed to load BPF program` followed by a long verifier log
The verifier explains *why* in the last lines of the log. Read from the
bottom up: the last instruction shown is the one it rejected, and the lines
above show the register states that led there. Common messages:

| Message (approximate) | Meaning | Usual fix |
|---|---|---|
| `invalid access to packet, off=X size=Y, R? ... offset is outside of the packet` | Read a header without proving it fits before `data_end` | Add `if ((void *)(hdr + 1) > data_end) goto malformed;` before the first access |
| `R0 invalid mem access 'map_value_or_null'` | Used a `bpf_map_lookup_elem` result without a NULL check | `if (!ptr) ...` before dereferencing |
| `invalid indirect read from stack` | A map key passed to a helper has uninitialised bytes (padding) | Zero the key: `struct k key = {};` or set every field, including `pad` |
| `back-edge from insn ... ` / `infinite loop detected` | A loop the verifier can't prove terminates | Bounded loop with a constant limit, or `#pragma unroll` |
| `cannot call GPL-restricted function from non-GPL compatible program` | `bpf_printk` and others need a GPL licence | Keep `char LICENSE[] SEC("license") = "GPL";` |
| `program of this type cannot use helper bpf_...` | Helper not allowed for XDP / TC | Choose a helper allowed for that program type |

To see the log for a program `fw` won't load, it's printed automatically by
libbpf on failure. Pipe it to a file: `sudo ./fw load veth0 2> verifier.log`.

### Noise you can ignore
- `libbpf: Kernel error message: Parent Qdisc doesn't exists` and
  `Exclusivity flag on, cannot modify`: expected netlink answers when creating
  or querying the `clsact` qdisc. `fw` now mutes both; if they appear again, a
  new TC call was added without the `silent_print` wrapper.

---

## 6. Runtime: traffic behaves wrongly

### 6.1 Nothing gets through at all (ping and TCP both fail)
Check in this order:
1. `ip link show veth0`. Is the **milestone 1** program (`count_packets` from
   `xdp_count.c`, which returns `XDP_DROP` for everything) attached instead of `xdp_fw`?
   `sudo bpftool prog show id <id>` shows its name.
   Fix: `sudo ip link set dev veth0 xdpgeneric off`, then `fw load`.
2. `sudo ./fw list`. Is there a broad source drop (`0.0.0.0/0 drop`,
   `10.0.0.0/24 drop`) without a more specific `pass`?
3. `sudo ./fw stats`. Is `malformed` rising? That would be a parser bug.
4. Unload the firewall entirely (`fw unload veth0`) and retry. If it still
   fails, the network itself is broken: rerun `sudo ./setup_net.sh`.

### 6.2 TCP connections hang or get reset (`ct_invalid` rises)
`ct_invalid` means "TCP packet with no live conntrack entry, not a bare SYN".
Possible causes:

| Cause | How to recognise it | Fix |
|---|---|---|
| **Strict pickup after a reload.** The connection was open before `fw load`, so the table has no entry for it | Only connections that survived a reload fail; new ones work | Expected in strict mode (the default). Reconnect, or `sudo ./fw set pickup loose` right after `fw load` so old connections are adopted (`ct_adopted` rises), then back to `strict` |
| **Entry expired.** Idle longer than its state's timeout (half-open 30 s, established 1 h, FIN_WAIT 60 s, CLOSED 10 s) | `ct_expired` rose too; `fw ct` showed the entry `(expired)` before | Expected. Raise the timeout in `fw_common.h` if it was too short |
| **TC egress program not attached.** The host's own SYN isn't recorded, so the server's SYN-ACK arrives with no entry | **Outbound** connections from the host fail, inbound ones work; `tc filter show dev veth0 egress` is empty | `fw unload` + `fw load` |
| **Entry evicted by the LRU.** Table full (65,536 entries) | Happens only under flood; `fw ct` shows ~65,536 connections | Expected under attack; milestone 6 adds SYN-flood mitigation |
| **Port reuse after CLOSED.** A new connection on the same 4-tuple before the CLOSED entry expired | Rare; only with fixed source ports (e.g. `hping3 -s` with `-k`) | A fresh SYN restarts the entry (`CLOSED → SYN_SENT`); check the client actually sends a SYN |

To see *which* packets were invalid, reload in debug mode and watch the
trace pipe (section 8.1):
```bash
sudo ./fw unload veth0; sudo ./fw load veth0 --debug
sudo cat /sys/kernel/debug/tracing/trace_pipe | grep ct_invalid
# ct_invalid 10.0.0.2:40312 -> 10.0.0.1:9000 flags=2
```
The reload empties the conntrack table, so reproduce the problem after it.
`flags` uses `CT_TCP_*` from `fw_common.h`: `1` SYN, `2` ACK, `4` FIN, `8` RST.
So `flags=2` is a bare ACK, `flags=3` a SYN-ACK.

### 6.3 A rule I added has no effect
1. **Was it stored the way you think?** `sudo ./fw list`. Then look at the
   raw bytes: `sudo bpftool map dump pinned /sys/fs/bpf/xdp_fw/port_rules`.
   For `tcp 9000`: key `06 00 23 28` (proto 6, pad 0, port 0x2328 in network
   order). If the port bytes are swapped (`28 23`), something converted twice.
2. **Right direction?** Port rules match the *destination* port of *inbound*
   packets (see section 2). Source rules match the *source* address of
   inbound packets. Nothing filters outbound traffic.
3. **Right protocol?** `fw add port tcp 53 drop` doesn't affect UDP DNS.
4. **A more specific pass wins.** With `10.0.0.0/24 drop` and `10.0.0.2/32
   pass`, traffic from 10.0.0.2 passes. Longest prefix wins, not
   insertion order.
5. **Is the firewall on the interface the traffic uses?** It's attached to
   `veth0` only. Traffic to `127.0.0.1` uses `lo` and never sees it.
6. **ICMP:** there are no ICMP rules; only a source rule can drop `ping`.
7. **Fragments:** non-first fragments skip port rules (no L4 header). The
   first fragment is still checked.

### 6.4 A rule I deleted is still in effect
`fw del` matches the **exact** stored key. `fw del src 10.0.0.2` (a /32) does
not remove `10.0.0.0/24`. It prints `no such rule` and exits 1. Run
`fw list` and delete exactly what's listed.

### 6.5 `fw ct` shows entries marked `(expired)`
Not a bug. Expiry is **lazy**: an entry is deleted only when the next packet
of that flow looks it up (or when the LRU evicts it). `fw ct` computes TTL
with the same `ct_timeout_s()` the kernel uses, so a negative TTL means "will
be removed on the next touch".

### 6.6 `fw ct` doesn't show my UDP / ping traffic
Conntrack tracks **TCP only**. UDP is filtered by port rules but not
tracked; ICMP is only counted.

### 6.7 IPv6 doesn't work at all (`ipv6_dropped` rises)
By design: IPv6 is **dropped by default**, because the firewall can't parse
IPv6, so passing it would skip every rule. This includes ICMPv6 neighbour
discovery, so even `ping -6` to a directly connected neighbour fails.
- Check: `sudo ./fw list` shows `ipv6    drop` under `settings:`.
- Fix (if you need IPv6): `sudo ./fw set ipv6 pass`. Takes effect on the next
  packet; IPv6 is then passed **without any inspection** (no rules, no
  conntrack).
- On a real interface, think before `fw load`: an SSH session over IPv6 is
  cut immediately.
- The policy is reset to drop by `fw unload` + `fw load` (fresh `config` map).

### 6.7b IPv6 still works although the policy is drop
1. `sudo ./fw list`: is `ipv6` really `drop` under `settings:`?
2. Is the traffic going through veth0? `ping -6 ::1` uses `lo`.
3. Is it *outgoing*? XDP only sees inbound frames. The host's own IPv6
   packets leave freely; only the replies are dropped.

### 6.9 Some new connections fail, `syn_limited` rises
The per-source SYN limit (default 100 SYN/s, burst 200) dropped them.
- Check: `sudo ./fw list` (the `syn-rate` / `syn-burst` lines) and
  `sudo ./fw stats | grep syn_limited` before/after the failing attempt.
- Which source? Load with `--debug` and watch for `syn_limited` lines in
  the trace pipe (section 8.1), or inspect the limiter:
  `sudo bpftool map dump pinned /sys/fs/bpf/xdp_fw/syn_rate`. Keys are
  source IPs in network order, which bpftool prints as a little-endian
  number: 10.0.0.2 = bytes `0a 00 00 02` = `33554442` (0x0200000a). Values
  are the GCRA arrival time in ns of `CLOCK_MONOTONIC`. A source whose value
  is well in the future is currently being limited.
- Fix for a legitimate heavy client or a NAT address: raise the limits
  (`fw set syn-rate 1000`, `fw set syn-burst 2000`), or `fw set syn-rate off`
  while testing. A source rule `pass` does **not** exempt a source from the
  limiter.
- The client retries anyway: TCP retransmits a dropped SYN after ~1 s, then
  2 s, 4 s ... So under a moderate limit, connections are *delayed* rather
  than refused.

### 6.10 A source is refused new connections, `halfopen_limited` rises
That source holds `halfopen-max` (default 256) connections that never
completed their handshake.
- Check: `sudo ./fw ct | grep -c '<source-ip>:.*SYN_'` shows its half-open
  entries; `sudo bpftool map dump pinned /sys/fs/bpf/xdp_fw/halfopen` shows
  the counter (low 32 bits of the value; key printed as a little-endian
  number, 10.0.0.2 = `33554442`).
- **Count much higher than `fw ct` shows?** The counter leaked: half-open
  entries were evicted by the LRU (table full) or a release lost 3 CAS races.
  It heals by itself ~32 s after the source stops sending new SYNs. If it
  doesn't, a release path is broken: test with `tests/run.sh` section 18
  (cap 1 + sequential connections fails if releases don't happen).
- **Legitimate cause:** a client whose SYN-ACKs don't come back to it (an
  asymmetric route), or a large NAT. Raise `halfopen-max` or set it `off`.
- Note: the host's own outgoing connections are never counted.

### 6.8 Connection states look wrong in `fw ct`
- `pkts<` stays 0 for connections the host answers: TC egress not attached
  (see 6.2).
- Stuck in `SYN_RECV`: the initiator's final ACK wasn't seen; usually the
  connection was aborted mid-handshake (it expires after 30 s).
- `CLOSED` right after the SYN: the destination port is closed, so the host
  answered with an RST. Expected.
- Remember the state machine is **flags-only**; it doesn't validate sequence
  numbers, so crafted packets with the right 4-tuple can move it.

---

### 6.11 SYN-flood demo numbers look wrong
- **Legit client succeeds although the queue should be full (cookies off):**
  it's a "proven" peer (cached TCP metrics). The demo sets
  `tcp_no_metrics_save=1`; for manual tests run
  `sudo ip tcp_metrics flush all`.
- **Half-open count shrinks by itself / higher than the cap:** spoofed
  sources without ARP entries (failed ARP deletes queued requests), or
  leftovers of a previous listener (they last ~1 s). `demo/syn_flood.sh`
  handles both; see milestone 6 step 3, "Problems hit".
- **`port 9000 already in use`:** a leftover listener; `sudo ss -ltnp
  'sport = :9000'` shows who.

### 6.12 Dashboard problems
Start with `curl -s localhost:8080/api/stats`: it shows exactly what the
page receives.

- **Every number is 0, status "Live":** the firewall is loaded but nothing
  is sending to veth0 (after 10 s the page says so). Generate traffic:
  `sudo demo/traffic.sh`.
- **"Firewall not loaded"** with `fw: cannot open /sys/fs/bpf/xdp_fw/stats`:
  nothing is attached (`sudo ./fw load veth0`). `demo/syn_flood.sh` and
  `tests/run.sh` both unload the firewall when they finish.
- **"Disconnected from dashboard server, retrying…":** `dashboard/server.py`
  isn't running (stopped, or the terminal closed). Start it again; the page
  reconnects by itself.
- **Gaps in the chart lines, "Counters reset at …":** the firewall was
  reloaded (counters restart at 0). Expected while `tests/run.sh` or
  `demo/syn_flood.sh` runs; `demo/traffic.sh` never reloads.
- **Server exits with `OSError: [Errno 98] Address already in use`:**
  another server already listens on 8080 (`ss -ltnp 'sport = :8080'`); stop it
  or use `--port`.
- **`run as root (fw reads BPF maps)`:** start it with `sudo`.
- **Browser on Windows can't open `http://localhost:8080/`:** WSL2
  forwards localhost to Windows by default. If that's turned off
  (`localhostForwarding=false` in `%UserProfile%\.wslconfig`), turn it back
  on and restart WSL (`wsl --shutdown`). Using the WSL VM's IP address instead
  won't work: the server deliberately listens on 127.0.0.1 only.
- **"Settings and rules" or "Connection tracking" shows `fw list: …` /
  `fw ct: …`:** that one `fw` call failed (the counters still work); the
  message is fw's own stderr. Usually a stale `./fw` built before step 4:
  run `make`.

### 6.13 Benchmark (`bench/compare.sh`) problems

- **`404 Not Found` while installing nftables or iptables:** the package lists
  are outdated. Run `sudo apt update`, then install again.
- **`apt update` ends with `The repository ... no longer has a Release file`:**
  one third-party package source is gone. The other lists are still refreshed,
  but `apt update` reports failure, so in `apt update && apt install ...` the
  install never runs. Run the `apt install` on its own. To silence the error,
  disable that source's file in `/etc/apt/sources.list.d/`.
- **`iptables-restore: ... Message too long`:** the netlink buffer is too small
  for 1000 rules; it happens without real root (e.g. in a user namespace).
  Run with `sudo`.
- **`note: this machine already has netfilter rules`:** for example Docker's.
  The run works, but `none` isn't a bare system; say so next to the results.
- **`an XDP program is already attached`:** `sudo ./fw unload veth0`.
- **Attack rates differ a lot between runs:** expected, attacker and server
  share the CPUs. Compare ns/packet, and close other programs.

### 6.14 `demo/record.sh`: `port 8080 in use`

A dashboard server is already running. Stop it (Ctrl-C in its terminal); the
script starts its own.

## 7. CLI (`fw`) errors

| Output | Exit code | Meaning |
|---|---|---|
| usage text | 2 | Wrong number/kind of arguments |
| `invalid CIDR` / `invalid prefix length` / `invalid IPv4 address` | 2 | Bad `src` argument (prefix must be 0–32) |
| `invalid port` | 2 | Port must be 1–65535 |
| `invalid protocol` | 2 | Only `tcp` or `udp` |
| `note: X has host bits set; using Y` | 0 | Not an error: the address was normalised to its network address |
| `no such rule: ...` | 1 | `fw del` key not present (exact match) |
| `cannot open /sys/fs/bpf/...` + hint | 1 | Not root, or not loaded (see section 5) |
| `iteration failed: ...` | 0 | Listing aborted early; rare. Rerun |
| `ipv6: drop` / `pickup: loose` ... | 0 | `fw set` succeeded |
| `invalid value 'x' for ipv6 (drop\|pass)` | 2 | Known setting, wrong word |
| `invalid value '0' for syn-rate (1-1000000\|default\|off)` | 2 | Numbers must be 1..max; `0` is rejected on purpose (it would read as "default"); use `off` to disable |
| `invalid value '0' for halfopen-max (1-1000000\|default\|off)` | 2 | Same rule as `syn-rate`: use `off` to disable |
| `invalid value 'off' for syn-burst ...` | 2 | A burst can't be off (the bucket needs ≥ 1 token); disable with `syn-rate off` |
| `usage: fw set ...` | 2 | Unknown setting name |

---

## 8. Debugging techniques

### 8.1 `bpf_printk` + trace pipe
```bash
sudo cat /sys/kernel/debug/tracing/trace_pipe       # or /sys/kernel/tracing/trace_pipe
```
Every `bpf_printk` call appears here, with CPU and timestamp. Tracing is
**off unless loaded with `--debug`** (`sudo ./fw load veth0 --debug`). With it
on, you get one line per passed TCP packet (`tcp ... flags=N`) and one per
`ct_invalid` drop. Never benchmark in debug mode.

- Nothing appears even with `--debug`? Check that it's really on:
  `sudo bpftool prog dump xlated name xdp_fw | grep -c trace_vprintk` prints
  2 with debug, 0 without.
- `cat: .../trace_pipe: Device or resource busy`: only **one** reader at a
  time, and another one is still open (often a `cat` suspended with Ctrl-Z
  or left in the background). `pgrep -af trace_pipe` finds it;
  `sudo pkill -f trace_pipe` removes it.
- A test script's `wait` hangs forever: bare `wait` waits for *every*
  background job of the shell, including stopped ones and old `nc -l`
  listeners. Check `jobs -l`; use `wait %N` / `wait $pid`, or read the trace
  in the foreground with `timeout` instead.
- The file doesn't exist? `sudo mount -t tracefs nodev /sys/kernel/tracing`
  and use `/sys/kernel/tracing/trace_pipe`.
- Lines from other programs appear too: the trace buffer is shared
  system-wide. Filter with `grep`.
- Format limits: `bpf_printk` with ≤ 3 arguments uses `bpf_trace_printk`;
  with more it uses `bpf_trace_vprintk` (kernel ≥ 5.16, up to 12 args).
  `%pI4` prints an IPv4 address from a pointer.

To add a temporary trace line, use the `DBG(...)` macro in `xdp_fw.c`, not
bare `bpf_printk`, so it disappears when debug is off.

### 8.2 Find out where a packet was dropped with tcpdump
In generic XDP the program runs **before** the point where tcpdump copies
packets on receive. So:
```bash
sudo ip netns exec test tcpdump -ni veth1 tcp port 9000    # what the client SENT
sudo tcpdump -ni veth0 tcp port 9000                       # what XDP let THROUGH (+ what the host sent)
```
A packet visible on `veth1` (sent) but missing inbound on `veth0` was
dropped by XDP. Then use the counter diff (section 3) to see which exit.
If it's visible inbound on `veth0` but the application never gets it, the
problem is above the firewall (no listener, the host's own iptables, etc.).

### 8.3 Inspect maps directly
```bash
sudo bpftool map show pinned /sys/fs/bpf/xdp_fw/conntrack     # type, size, max_entries
sudo bpftool map dump pinned /sys/fs/bpf/xdp_fw/stats         # raw counters
sudo bpftool map dump pinned /sys/fs/bpf/xdp_fw/conntrack     # raw entries (with BTF: field names)
```
Since the object has BTF, `bpftool` prints keys and values as named struct
fields. Comparing these to `fw ct` output catches parsing bugs in `fw`.

### 8.4 Craft exact packets with hping3
```bash
sudo ip netns exec test hping3 -S -c 1 -p 9000 10.0.0.1   # one SYN
sudo ip netns exec test hping3 -A -c 1 -p 9000 10.0.0.1   # one stray ACK (expect ct_invalid +1)
sudo ip netns exec test hping3 -2 -c 1 -p 9001 10.0.0.1   # one UDP packet
sudo ip netns exec test hping3 -1 -c 1 10.0.0.1           # one ICMP echo
```
Always use `-c 1` plus a counter diff: one packet in, one counter changed.

### 8.5 Check what's really running
```bash
sudo bpftool prog show name xdp_fw          # id, load time, map ids
sudo bpftool prog dump xlated name xdp_fw   # the instructions the verifier accepted
```
If `load time` is older than your last `make`, you're testing old code
(see section 4).

---

## 9. Full manual reset

When state is confused (crash mid-load, manual experiments), remove
everything by hand, then start clean:
```bash
sudo ./fw unload veth0                                   # try the normal way first
sudo ip link set dev veth0 xdpgeneric off                # any XDP program
sudo tc filter del dev veth0 egress pref 1               # our TC filter (priority 1)
sudo tc qdisc del dev veth0 clsact                       # the clsact hook itself
sudo rm -rf /sys/fs/bpf/xdp_fw                           # pinned maps
sudo ./setup_net.sh                                      # recreate the network (also resets the above)
make && sudo ./fw load veth0
```
`setup_net.sh` deletes and recreates the veth pair, which by itself
detaches every program on it. The pinned maps live on bpffs, not on the
interface, so the `rm` (or `fw unload`) is still needed.

---

## 10. When `tests/run.sh` fails

**It refuses to start:**

| Message | Fix |
|---|---|
| `run as root: sudo tests/run.sh` | Use sudo |
| `missing tool: X` | `sudo apt install hping3` / `netcat-openbsd` / ... |
| `./fw is older than xdp_fw.c; run 'make'` | `make` as your user, then rerun. (It won't build as root, so the repo doesn't end up with root-owned files) |
| `TCP port 9000 is already in use on the host` | A leftover listener from manual testing; the message shows its PID. `sudo pkill -9 -f 'nc -l 9000'`. Plain `pkill`/`kill` isn't enough for a job **stopped** with Ctrl-Z (`jobs` shows `Stopped`): SIGTERM stays pending until the process resumes, while SIGKILL (`-9`) can't be blocked. `sudo` because a listener started with `sudo` (e.g. in the netns) is root-owned |
| `setup_net.sh failed` | Its output is printed; usually a leftover netns or interface. `sudo ./setup_net.sh down`, then rerun |
| `fw load veth0 failed` | The load error is printed; see section 5 |

**A check fails.** Each failure shows evidence right under it:
- **Counter check** (`FAIL  ct_invalid +0 (want = 3)`): followed by *every
  counter that moved in that step*. Compare with the decision path in
  section 2. Example: if `tcp +3` moved but `ct_invalid` didn't, the packets
  were parsed as TCP but conntrack let them through. Look at `ct_track()`'s
  `unknown:` branch, and check `fw list` for `pickup loose` left on.
- **Command check** (`FAIL  data arrived`): followed by the command's last
  15 output lines.

Then reproduce that one section by hand. Every section in `tests/run.sh` is
a short block of plain commands; copy it, replacing `hp` with
`sudo ip netns exec test hping3`, and run it with `--debug` loaded
(section 8.1) to see each packet.

**Flaky failures** (pass on rerun):
- `icmp +3 (want = 2)` or similar: some extra packet arrived during the
  step. Most likely a leftover process from an earlier manual test
  (`pgrep -a nc; pgrep -a hping3`).
- Section 3/4/15 `data arrived` fails only occasionally: the listener wasn't
  ready within 0.3 s on a heavily loaded machine. Rerun; if it persists,
  raise the `sleep 0.3` in that section.
- Section 16 `--debug: all N trace calls ... kept` fails: compare
  `sudo bpftool prog dump xlated name xdp_fw | grep -c trace_vprintk` with
  `llvm-objdump -d --mcpu=v3 --section=xdp xdp_fw.o | grep -c 'call 0xb1'`.
  The expected number comes from the **object file**, not from counting
  `DBG()` lines: clang can merge identical tails (it does for the
  `syn_limited` / `halfopen_limited` traces). Is `xdp_fw.o` older than `fw`?
  Rebuild with `make`.
- `ct_new` lower than expected while nothing was dropped (`ct_invalid`,
  `syn_limited` unchanged): some packets reused the 4-tuple of an existing
  entry. Every `hp` call must have its own `-s BASE` source-port range; see
  the comment above `hp()` in `tests/run.sh`.
- Section 13 (`(expired)`) depends on the 10 s CLOSED timeout. If
  `CT_TIMEOUT_CLOSED_S` was changed in `fw_common.h`, adjust the wait.

**Skipped sections:** 11 (IPv6) is skipped when `setup_net.sh` couldn't add
IPv6 addresses; 16 (debug flag) when `bpftool` isn't in root's `PATH`
(`sudo which bpftool`).

