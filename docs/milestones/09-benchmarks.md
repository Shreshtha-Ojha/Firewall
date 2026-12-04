# Milestone 9: benchmarks against iptables and nftables

**Status:** in progress.
- **Step 1: the benchmark tool** (`bench/compare.sh`, `bench/report.py`):
  done 2026-12-04. A quick check (5 s, 1 repetition) ran all 28 combinations
  and passed the validity checks below.
- Step 2 (next): the full run on WSL2, results recorded here.
- Step 3: final numbers on native Linux.

No results are recorded yet, on purpose: only numbers from complete runs go here.

---

## Step 1: the benchmark tool

### Goal

The project claims that filtering in XDP is cheaper than filtering in
iptables/nftables. This step builds the experiment that can confirm *or
refute* it: the same policy, traffic and measurements, with only the mechanism
changing.

### Concepts

**Netfilter** is the kernel's filtering framework: a set of *hooks* inside the
IP stack where modules can inspect packets. **iptables** and **nftables** are
two ways of putting rules on these hooks. Modern `iptables` is usually a
translator that stores its rules in nftables (`iptables --version` prints
`nf_tables`; the old implementation prints `legacy`).

**Where each one drops a packet:**

```
 NIC / veth
    |
    v
 generic XDP   <-- this firewall (after the skb is allocated, in generic mode)
    |
    v
 IP receive    (header checks; IpInReceives is counted here)
    |
    v
 raw/PREROUTING  <-- iptables / nft: blocklist, SYN rate limit
    |
    v
 conntrack       (netfilter looks up or creates the connection)
    |
    v
 routing
    |
    v
 filter/INPUT    <-- iptables / nft: connection state, connection cap
    |
    v
 TCP / UDP socket
```

This explains a column that looks odd at first: with iptables and nft, all
attack packets still "reach the IP stack", because their first hook comes after
that counter. With XDP they don't.

**Generic versus native XDP.** In native mode, the driver runs the program
before an skb (the kernel's packet structure) exists, and skipping that
allocation is where XDP's famous speed comes from. In generic mode, which this
project uses, the skb already exists, so the advantage is only the IP stack and
netfilter work that is skipped. Expect a smaller difference here than in
published XDP numbers.

**Rule lookup cost.** An iptables chain is a list walked from the top: cost
grows with the number of rules. An nftables *set* is a hash table, and this
firewall's LPM trie walks at most the address bits: neither grows in proportion
to the number of entries.

**Softirq time** is CPU time the kernel spends handling received packets
outside any process. Divided by the number of attack packets it gives a cost
per packet, but only when the attack is nearly the only traffic.

### The policy, three times

| Rule | XDP firewall | iptables | nftables |
|---|---|---|---|
| Blocklist | `src_rules` LPM trie | one rule per address, `raw` | set lookup, `raw` priority |
| 100 SYN/s per source, burst 200 | `syn_limited()` | `hashlimit`, `raw` | dynamic set + `limit rate over`, `raw` |
| 256 half-open per source | `ho_reserve()` | `connlimit` | dynamic set + `ct count over` |
| Drop TCP outside any connection | `ct_track()` | `conntrack` INVALID, or NEW without SYN | same with `ct state` |

### Scenarios

| Name | Traffic | Question |
|---|---|---|
| `clean` | user only | What does each firewall cost when nothing is wrong? |
| `udp-flood` | flood from a blocked address, plus download | Does the user's throughput survive? |
| `udp-drop` | same, no download | CPU time per dropped packet |
| `udp-drop-1k` | same, 1000 blocklist entries, attacker last | How does that cost scale with rules? |
| `syn-flood` | 1 spoofed source, SYN cookies off | Does the firewall alone save the server? |
| `syn-cookies` | 1 spoofed source, cookies on | What does it add to the Linux default? |
| `syn-flood-8` | 8 spoofed sources, cookies on | Distributed flood |

### Files changed

| File | Change |
|---|---|
| `bench/compare.sh` (new) | Runs every scenario × mode × repetition, writes one JSON object per run |
| `bench/report.py` (new) | Medians, tables (`--markdown` for the docs), differences against `none` |
| `bench/udp_sink.py` (new) | The UDP service under attack |
| `.gitignore` | `bench/out/` (raw results) |

### Code walkthrough

- **`blocklist`** prints the blocked addresses with the attacker last. All
  three firewalls are loaded from the same list, so they can't differ.
- **`iptables_up`** loads its rules with `iptables-restore --noflush`: one
  transaction instead of 1000 commands, and existing rules are kept. The rules
  live in their own chains (`XFWB_RAW`, `XFWB_IN`) reached by one jump each, so
  removing them can't touch anything else.
- **`nft_up`** uses its own table, `xfw_bench`; deleting the table removes
  everything.
- **`fw_dropped`** adds up every drop counter of the active mode. For XDP that
  is six counters: each drop path increments exactly one, so the sum counts
  every dropped packet once.
- **`mode_down` deletes the server's netfilter connections.** A remembered
  connection would let a SYN with the same ports skip the "new connection"
  rules in the next run: the same class of problem as the half-open cap bug in
  milestone 8.
- **`drop_empty_tables`.** iptables leaves its tables behind, empty but still
  hooked, so a later `none` run would pay for them. They are removed only if
  they didn't exist before and contain no rules.
- **The loop interleaves modes within each repetition**, so slow drift (heat,
  background work) affects all modes alike instead of penalising the last one.

### Design decisions

- **Give the competitors their best normal setup.** Blocklist and SYN limit go
  in `raw`, before conntrack. In `INPUT` they would be slower, and the
  comparison would be easy to dismiss.
- **An nftables set, but plain iptables rules.** That is how each is commonly
  used. `ipset` would give iptables a hash lookup as well; the `udp-drop-1k`
  result is therefore about rule *lists*, not about all that iptables can do.
- **Not covered: nftables' `ingress` hook**, which runs before the IP stack and
  is the closest netfilter has to XDP. A possible extra mode.
- **Cost per packet has its own scenarios.** The first version divided softirq
  time by attack packets in every scenario, but with a multi-Gbit/s download
  running, much of that time belongs to the download.

### Limits of the experiment

- **Attacker, user and server share one machine's CPUs.** `hping3 --flood`
  sends as fast as its CPU time allows, so the attack rate differs between
  runs. Compare ns/packet and user success, not raw attack rates.
- **The connection caps are not identical:** `connlimit` and `ct count` count
  all of a source's connections, this firewall only half-open ones.
- **WSL2's clock may itself run a few percent fast** (it needs those steps back
  to match Windows). Absolute rates would be off by that much, equally for all
  modes; comparisons between modes are not affected.
- **veth is not a network card:** no hardware queues or interrupts.

### Problems hit

- **XDP drops were undercounted.** The first version read only the `dropped`
  counter (rule drops), so a SYN flood stopped by the rate limiter would have
  shown almost no drops. Found by reading the code against `xdp_fw.c` before
  the first run.
- **`iptables-restore: Message too long`** with 1000 rules in an unprivileged
  namespace: without real root, iptables can't enlarge its netlink buffer. The
  sandbox test used 300 rules instead.
- **`404 Not Found` when installing nftables:** outdated package lists; run
  `sudo apt update` first.

- **Some 5 s runs were recorded as 3.6 s.** The script timed runs with `date`,
  the wall clock. WSL2 synchronises that clock with Windows by *stepping* it;
  measured here: three steps of about −1.4 s in 100 s. A step inside a run made
  its rates and softirq % about 1.4 times too high (one nft run showed 710 kpps
  instead of about 496). ns/packet was unaffected, because the duration cancels
  out. The script now uses `/proc/uptime`, which only moves forward. The quick
  check has this error, so its numbers aren't used as results.

### How to test it

```bash
sudo apt update; sudo apt install iperf3 iptables nftables conntrack hping3
make
sudo ./setup_net.sh
sudo bench/compare.sh --duration 5 --reps 1      # quick check
sudo bench/compare.sh                            # full run: 10 s x 3 repetitions
bench/report.py bench/out/compare-*.jsonl --markdown   # give it ONE results file
```

Expected: one line per run, then one table per scenario. Checks that a run is
valid:

- `fw drops` is close to `attack` in every mode except `none`.
- In `syn-flood`, `none` locks the user out and the others don't.
- In `syn-flood`, the half-open peak is about 256 with a firewall.

### Viva / interview questions

1. **Why can XDP be cheaper than iptables if both just drop the packet?** It
   decides earlier, so the IP receive path and netfilter hooks never run; in
   native mode the skb allocation is skipped too.
2. **Why put the iptables blocklist in `raw`?** It runs before conntrack, so a
   dropped packet costs no connection lookup or allocation.
3. **Why do iptables drops still count as "reached the IP stack"?** The
   `IpInReceives` counter is incremented before the PREROUTING hook.
4. **Why is the attacker last in the 1000-entry list?** It's the worst case for
   a list walked in order. An attacker matched by the first rule would hide the
   cost.
5. **Why medians and interleaved modes?** A median ignores a single disturbed
   run; interleaving spreads slow drift over all modes.
6. **Why is ns/packet missing in most scenarios?** Softirq time also includes
   the user's download there, so the division would be meaningless.
7. **What does generic mode do to the result?** It understates XDP, because the
   skb is already allocated when the program runs.
8. **What is unfair about the comparison?** The iptables blocklist could use
   `ipset`, nftables has an earlier `ingress` hook, and the connection caps
   count slightly different things.
