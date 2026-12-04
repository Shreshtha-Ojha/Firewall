# Demo script: what to do and say

For the demo video and live presentations. About 3 minutes.

## Before recording

```bash
make
sudo demo/record.sh          # network + firewall + dashboard + browser, then the demo
```

1. Terminal on the left half of the screen (Win+Left), browser on the right
   (Win+Right). Terminal at least 85 columns wide, font large enough to read
   in a video.
2. Close other notifications and heavy programs.
3. Start the recorder, press Enter in the terminal.
4. Each phase ends with "press Enter for phase N": finish your sentence, then
   press it. The status lines keep running meanwhile.

`--auto` runs without pauses (~80 s); `--phase-seconds 25` gives more time.

## Talk track

**Opening (before phase 1).** "This is a stateful firewall I wrote in eBPF. It
runs at XDP, the first point where Linux can look at a received packet. On the
left is a real user connecting to a server five times a second. On the right is
the firewall's own view, live."

| Phase | Point at | Say |
|---|---|---|
| 1 baseline | left: `OK 5/5` | "No attack. Every connection succeeds in well under a millisecond." |
| 2 unprotected | left: `FAILING`; right: drops at 0, TCP rate up | "Now an attacker sends hundreds of thousands of connection requests a second from a fake address, and never completes one. The server keeps a slot for each. The slots are gone in milliseconds, and the real user is locked out. I've turned the firewall's limits off, and Linux's own defence too, so we see the bare attack." |
| 3 protected | left: `OK` again; right: drops/s, reason "SYN rate limit" | "Same attack, still running. I switch the limits on: a hundred new connections per second per source, and at most 256 unfinished ones. The flood is dropped before the kernel's network stack sees it, and the user is back. I restarted the server here, because old half-open connections would take about a minute to time out." |
| 4 many sources | left: `FAILING`; right: 8 sources at the cap | "This is the limit of the idea. Eight fake addresses each get their own allowance, and together that is enough to fill the queue. Faking addresses costs an attacker nothing." |
| 5 SYN cookies | left: `OK`; right: drops unchanged | "So defence needs layers. Linux SYN cookies need no slot per connection. The firewall still drops about 99.9% of the flood; cookies handle the small rest." |

**Closing.** "The firewall removes the volume cheaply, and the kernel handles
what's left. How cheap, compared with iptables and nftables, is what the
benchmark measures."

## If something goes wrong

- **A single `FAILING` or `DEGRADED` line at the start of a phase** is the
  switchover. Wait a second or two.
- **Phase 3 keeps failing:** stop with Ctrl-C (everything is restored) and
  start again; if it repeats, see [TROUBLESHOOTING 6.11](TROUBLESHOOTING.md).
- **The dashboard shows an error:** the page reconnects by itself.

## Questions to expect

The model answers are in [milestone 8](milestones/08-attack-demo.md) and
[milestone 6](milestones/06-syn-flood-and-rate-limiting.md). The likeliest:
why turn SYN cookies off? Why not a global limit instead of one per source?
What happens to a real user who shares an address with an attacker?
(That user shares the attacker's allowance: 100 SYN/s in total.)
