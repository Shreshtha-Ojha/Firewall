# Milestone 8: attack demo

**Status:** done (2026-12-04).
- **Step 1: scripted, captioned demo (`demo/attack_demo.sh`)**: done
  2026-12-01 (first run below).
- **Step 2: first run, and a firewall bug it exposed**: the half-open cap
  didn't cover entries created while it was off. Fixed 2026-12-01
  (`tests/run.sh` section 23; full suite 159/159).
- **Step 3: recording setup (`demo/record.sh`) and
  [talk track](../DEMO_SCRIPT.md)**: done 2026-12-04, confirmed with the real
  firewall.

---

## Step 1: the scripted demo

### Goal

Milestone 6 measured the SYN-flood defence with a table of numbers
(`demo/syn_flood.sh`). That proves it, but it doesn't *show* it. This
milestone turns the same experiment into something you can watch, record
and present: one command that walks through the attack in phases, with a
caption saying what's happening and what to expect, a live line per second
showing what a real user experiences, and the dashboard showing what the
firewall does.

### Concepts

Everything here was introduced earlier; this is a quick map of which piece
plays which role.

| Role | Played by |
|---|---|
| Server under attack | `demo/tcp_server.py` on 10.0.0.1:9000 (host) |
| Real user | `demo/legit_live.py` in netns `test` (10.0.0.2): 5 connects/s, 1 s timeout, one status line per second |
| Attacker | `hping3 -S --flood -a 10.0.0.10X` in netns `test`: spoofed SYNs |
| Firewall | `xdp_fw` on veth0; protections switched with `fw set syn-rate` / `fw set halfopen-max` |
| Linux's own defence | SYN cookies (`net.ipv4.tcp_syncookies`) |
| What the firewall sees | the dashboard (milestone 7) |

**Why SYN cookies are off for phases 1–4.** With cookies on (the Linux
default), the kernel survives a single-source flood by itself (milestone 6
measured 30/30 successful connects without any firewall), so the attack
would look harmless and the firewall's effect invisible. Turning them off
shows each layer on its own; phase 5 turns them back on to show them as the
backstop.

**Why the firewall stays loaded.** `syn_flood.sh` loads and unloads the
firewall between scenarios, which resets every counter and breaks the
dashboard's lines. Here the XDP program stays attached and only its limits
change (`fw set ... off` / `default`), so the dashboard shows one continuous
story. "Limits off" isn't quite "no firewall" (packets are still parsed and
tracked), and the captions say "firewall limits OFF" for that reason.

**Why the listener is restarted at phase 3 (and only there).** Phase 2
fills the server's SYN queue with half-open connections, and Linux keeps
each one for about a minute (5 SYN-ACK retries: 1 + 2 + 4 + 8 + 16 s, then
a final wait). Switching the limits on doesn't remove what's already queued,
so without a restart phase 3 would show "FAILING" for a minute before
recovering. A real server would recover the same way, just slower; the
restart (stated in the caption) makes the effect visible within the phase.
Phases 4 and 5 deliberately keep the live queue: their effects (refilling
it, cookies taking over) happen on top of it.

### Files changed

| File | Change |
|---|---|
| `demo/attack_demo.sh` (new) | The five phases, captions, setup and full restore |
| `demo/legit_live.py` (new) | The real user: one status line per second (OK / DEGRADED / FAILING, connects, median ms or failure kinds) |

### Code walkthrough

**The phases** (default 15 s each, `--phase-seconds N`; `--step` waits for
Enter before each phase, for live presentations):

| # | Action | Expected user line | Expected dashboard |
|---|---|---|---|
| 1 | nothing | OK 5/5, < 1 ms | quiet |
| 2 | `fw set syn-rate off`, `fw set halfopen-max off`, flood from 10.0.0.100 | FAILING, timed out | TCP rate jumps, drops ~0, `ct_new` huge |
| 3 | `fw set ... default`, restart listener | OK | drops/s ≈ flood rate (SYN rate limit), 10.0.0.100 `256 / 256 at cap` |
| 4 | floods from 10.0.0.101–107 too | FAILING | 8 initiators at cap |
| 5 | `sysctl net.ipv4.tcp_syncookies=1` | OK | unchanged: the firewall still drops ~all of it |

(These are the predictions from milestone 6's measurements; step 2 records
what actually happens.)

**Why phase 3 recovers and phase 4 doesn't**, in numbers: with cookies off,
Linux starts refusing SYNs from unknown peers when the SYN queue is ¾ of
`tcp_max_syn_backlog` (512) full, i.e. at 384 entries. One capped source
holds at most 256 < 384: the queue never reaches the threshold. Eight
sources hold up to 8 × 256 = 2048 > 384.

**The phase label.** `attack_demo.sh` writes the phase name into a file;
`legit_live.py` re-reads it every second, so each status line says which
phase it belongs to:

```
== Phase 2/5: SYN flood, firewall limits OFF ==
   $ ./fw set syn-rate off
   ...
  [unprotected ] FAILING  0/1 connects   1 timed out
```

A separate process can't share a shell variable; a file is the simplest
channel.

**Restoring everything.** One `EXIT` trap undoes every change, also on
Ctrl-C: stops all floods, the user and the server; restores both sysctls;
deletes the fake ARP entries; and either unloads the firewall (if the demo
loaded it) or puts back the previous `syn-rate`/`halfopen-max` values, read
at the start with `fw list --json` (exactly: `default`, `off` or a number).

**Failure kinds in the user line.** `legit_live.py` reports *why* connects
fail: `timed out` (no answer: the SYN or SYN-ACK was dropped, the signature
of a full SYN queue) versus e.g. `connection refused` (RST: nothing
listening). The first version printed "timed out" for every failure; a test
against a closed port showed "timed out" for what was really a refusal, so
it now counts each error kind separately.

### Design decisions

- **One continuous firewall** (switch limits, don't reload): the dashboard
  is half of the demo, and reloads would break it.
- **Captions state the expectation before it happens.** A viewer knows what
  to look for; if reality differs, that's visible too.
- **Restart the listener once, and say so**, rather than hiding the ~1 min
  recovery time of a real server or making phases a minute long.
- **Spoofed on-link sources with fake ARP entries**, as in milestone 6: no
  backscatter to real hosts, and no lab-only ARP-failure artifact.
- **A 1 s timeout for the user** (5 attempts/s) so a change of phase shows
  in the next line; milestone 6's 3 s timeout measured more precisely but
  reacted slowly.

### Problems hit

- `legit_live.py` labelled every failure "timed out" (see walkthrough).

### How to test it

```bash
make
sudo ./fw load veth0                 # optional: the demo loads it if needed
sudo dashboard/server.py             # terminal 1, open http://localhost:8080/
sudo demo/attack_demo.sh             # terminal 2 (~80 s)
sudo demo/attack_demo.sh --step      # same, Enter before each phase
```

After it ends (or Ctrl-C): `sysctl net.ipv4.tcp_syncookies` shows the old
value, `ip neigh show dev veth0` has no 10.0.0.10X entries, and `fw list`
shows the previous settings.

### Viva / interview questions

1. **Why turn SYN cookies off for the demo?** With cookies on, Linux alone
   survives a single-source flood, which hides what the firewall does; off
   shows each layer separately, phase 5 shows them together.

2. **Why does one capped attacker not hurt the user, but eight do?** The
   kernel starts dropping unknown peers' SYNs at 384 queued half-open
   connections; one source is capped at 256, eight at 2048.

3. **Why restart the server at phase 3?** Half-open connections already in
   the queue stay ~1 minute (SYN-ACK retries); the limits only stop new ones.

4. **What does "limits off" still do?** The XDP program still parses and
   tracks every packet; only the per-source SYN rate limit and half-open
   cap are disabled.

5. **How does the demo avoid hurting real hosts?** Spoofed addresses are
   unused local ones with fake ARP entries, so SYN-ACKs never leave the
   machine.

6. **Why does the user's line distinguish "timed out" from "refused"?** A
   timeout means the handshake got no answer (full queue, dropped packet);
   refused means an RST came back (nothing listening). Different causes.

7. **How is the demo safe to interrupt?** A single EXIT trap restores the
   sysctls, ARP entries and firewall state, whichever phase it stopped in.

---

## Step 2: first run, and the bug it found

### What the first run showed (2026-12-01)

| Phase | Predicted | Observed |
|---|---|---|
| 1 baseline | OK | OK 5/5, median 0.3–0.6 ms ✓ |
| 2 unprotected | FAILING | FAILING from the 2nd second ✓. Dashboard: drops 0, TCP 240K/s, new connections 226K/s |
| 3 protected | OK | **OK for ~4 s, then FAILING until the end ✗** |
| 4 many-sources | FAILING | FAILING ✓. TCP 1.6M/s (8 floods), all dropped by the SYN rate limit, ~700–800/s by the half-open cap |
| 5 syncookies | OK | one timeout, then OK 5/5 ✓ |

### Diagnosis of phase 3

The dashboard during phase 3 had two numbers that don't fit together:

- **Half-open cap: 0 drops/s**, although the cap was on and 10.0.0.100 was
  flooding.
- **New connections: 2–7/s**, although the SYN rate limit lets 100 SYN/s
  per source through.

So ~100 SYNs/s passed the rate limit and reached the server, yet created no
conntrack entry and never met the cap. The path that does that is the
**existing-entry path** of `ct_track()`:

1. In phase 2 (cap off) the flood created entries as fast as it could:
   the conntrack table (65,536 entries, LRU) filled with half-open entries
   from 10.0.0.100, one per source port, and with the cap off **none was
   counted** (no `CT_HO_COUNTED` bit).
2. hping3 cycles through source ports, so in phase 3 nearly every SYN the
   rate limit allowed had the 4-tuple of one of those entries. For the
   firewall that's a *retransmitted SYN of a known connection*: update the
   entry, pass. The cap is only checked when an entry is **created**.
3. The restarted listener had no record of those connections, so each SYN
   became a new half-open connection in the kernel: ~100/s. After a few
   seconds the queue passed the kernel's 384 threshold (cookies off), and
   the user was locked out.

**The bug:** the half-open cap covered only SYNs that create an entry.
Half-open entries created while the cap was off (or set higher) were never
counted, and SYNs on them bypassed the cap. Invisible when the cap is on
from the start, but switching protection on *during* an attack is exactly
when it matters.

(This probably also explains the milestone 7 observation that the cap
dropped only ~32 SYNs/s during `traffic.sh` floods instead of ~100/s.
Unconfirmed.)

### The fix

In `ct_track()`, existing-entry path, before the entry is refreshed:

```c
if (ingress && dir_orig && (flags & CT_TCP_SYN) && !(flags & CT_TCP_ACK) &&
    ct_is_halfopen(st) && !(st & CT_HO_COUNTED)) {
    int r = ho_reserve(initiator, now);
    if (r == HO_FULL)
        return CT_HALFOPEN_FULL;          // caller: halfopen_limited, drop
    if (r == HO_RESERVED) {
        // CAS the CT_HO_COUNTED bit in; if the entry left half-open or
        // another CPU counted it first, release the slot again.
    }
}
```

- **Only an initiator's SYN on an uncounted half-open entry** triggers it.
  A retransmitted SYN of a counted connection passes as before; ACKs, RSTs
  and the host's own (egress) packets are untouched.
- **Before `last_seen_ns` is updated**, so a refused SYN doesn't keep the
  entry alive; it expires after 30 s like any abandoned handshake.
- **Exactly-once accounting is preserved.** The bit is set with a
  compare-and-swap, because TC egress may be changing the state at the same
  moment. If the CAS finds the entry no longer half-open, or already
  counted (another CPU won), the reserved slot is given back with
  `ho_release()`. From then on the existing rules apply: the CAS that moves
  the entry out of half-open releases the slot, or the expiry delete does.

### Regression test (`tests/run.sh` section 23)

Written *before* the fix, reproducing the bug deterministically:

1. `fw set halfopen-max off`; 5 SYNs from spoofed 10.0.0.7, source ports
   52000–52004 → 5 uncounted half-open entries (`ct_new +5`).
2. `fw set halfopen-max 2`; the **same** 5 SYNs → `ct_new +0`,
   `halfopen_limited +3`, and `fw ct --json` shows 10.0.0.7 with 5 half-open,
   **2 counted**. (Without the fix: `halfopen_limited +0`, 0 counted.)
3. The same 5 again → `halfopen_limited +3` (the 2 counted pass as
   retransmits; the 3 uncounted are still refused).

### After the fix (2026-12-01)

- `tests/run.sh`: 159/159, including section 23.
- Demo rerun, dashboard during phase 3: drops ~528K/s, all by the SYN rate
  limit, and now **half-open cap 100/s**, exactly the 100 SYN/s per
  source the rate limit lets through. Every one of them now meets the cap
  check and is refused, instead of 0/s before. New connections 5.0/s: the
  user's 5 connects per second (the flood creates none).
- Terminal, same rerun: phase 3 shows one `FAILING 0/1` line (the second
  in which the limits are switched and the listener restarts), then
  **`OK 5/5`, median 0.2–0.3 ms, for all 15 remaining lines** (first run:
  OK for ~4 s, then FAILING). Phase 4: one `DEGRADED 1/2`, then `FAILING`
  for the rest, as predicted: 8 sources × 256 half-open > 384.

All five phases now behave as captioned.

### Problems hit

- The demo's phase 3 failure (above). Lesson: a demo that switches a
  defence on *at runtime* tests a different path from a test suite that
  configures it *before* traffic. Section 23 now covers that path.

---

## Step 3: recording setup and talk track

### Goal

The demo needed three terminals' worth of preparation (network, firewall,
dashboard) before it could be recorded. `demo/record.sh` does it in one
command, and [DEMO_SCRIPT.md](../DEMO_SCRIPT.md) says what to point at and say.

### Files changed

| File | Change |
|---|---|
| `demo/record.sh` (new) | Sets up whatever is missing, starts the dashboard, opens the browser, runs the demo with pauses, cleans up |
| `docs/DEMO_SCRIPT.md` (new) | Preparation, talk track per phase, recovery, likely questions |

### Code walkthrough

- **It only undoes what it did.** `LOADED=1` is set only if the script loaded
  the firewall; a firewall that was already loaded stays loaded.
  `attack_demo.sh` applies the same rule to itself, so when it runs inside
  `record.sh` it finds the firewall loaded and leaves it alone. The dashboard
  therefore keeps its history until the very end.
- **`setsid python3 dashboard/server.py`.** Ctrl-C sends SIGINT to every
  process in the terminal's foreground process group. `setsid` puts the server
  in its own session, so it isn't hit; the script's `EXIT` trap stops it.
- **The browser is opened as `$SUDO_USER`**, not as root. On WSL that means
  asking Windows (`cmd.exe /c start URL`). It is best effort: if it fails, the
  address is on the screen.

### Design decisions

- **A wrapper, not new options in `attack_demo.sh`.** The demo stays usable on
  its own, and setup doesn't mix with the experiment.
- **No automatic window placement.** It differs per desktop; two key presses
  do it.
- **Pauses on by default**, because a narrated recording needs them
  (`--auto` removes them).

### How to test it

```bash
sudo demo/record.sh
```

Expected: the browser opens the dashboard; Enter starts phase 1; each phase
waits for Enter; after phase 5 the dashboard stays up until Enter. Afterwards
`ip link show veth0` shows no `xdp` (if it wasn't loaded before), and nothing
listens on port 8080.

**Tested first** in an unprivileged network namespace with a stand-in for `fw`
(BPF can't be loaded there): setup, dashboard, pauses, cleanup.

**Run with the real firewall (2026-12-04), 15 s per phase, with pauses:**

| Phase | User line | As captioned? |
|---|---|---|
| 1 baseline | `OK 5/5` throughout, median 0.3–0.7 ms | yes |
| 2 unprotected | one `DEGRADED 4/5`, then `FAILING` to the end | yes |
| 3 protected | one `FAILING` (switchover), then `OK 5/5` to the end, median 0.2 ms | yes |
| 4 many sources | one `DEGRADED 3/4`, then `FAILING` to the end | yes |
| 5 SYN cookies | one `FAILING` (switchover), then `OK 5/5` to the end, median 0.4–0.5 ms | yes |

On the dashboard (read off the chart), drops by the SYN rate limit ran at about
0.5M/s with one source, and mostly 0.9–1.2M/s with eight, after a first peak
near 1.8M/s. Total dropped since load: 48M. The dashboard stayed live after the
demo finished, as intended.

### Viva / interview questions

1. **Why `setsid` for the dashboard server?** Ctrl-C signals the whole
   foreground process group; a separate session keeps the server out of it, so
   it is stopped by the cleanup trap, in order.
2. **How do two nested scripts avoid unloading each other's firewall?** Each
   remembers whether *it* loaded the program and unloads only then.
3. **Why not run the browser as root?** It processes untrusted content and
   would leave root-owned files in the user's profile.
