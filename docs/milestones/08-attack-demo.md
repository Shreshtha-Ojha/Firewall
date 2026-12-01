# Milestone 8: attack demo

**Status:** in progress.
- **Step 1: scripted, captioned demo (`demo/attack_demo.sh`)**: written
  2026-12-01; not yet run as root.
- Step 2: run it, record what each phase really shows, fix what's off.
- Step 3: a recording-ready setup (terminal + dashboard side by side) and a
  short script of what to say, for the demo video (milestone 10).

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
