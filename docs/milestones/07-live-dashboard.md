# Milestone 7: live web dashboard

**Status:** in progress.
- **Step 1: machine-readable counters (`fw stats --json`)**: done
  2026-12-01 (`tests/run.sh` section 19; full suite 136/136).
- Step 2: dashboard server: polls `fw stats --json` once a second and pushes
  each snapshot to browsers (Server-Sent Events), localhost only. Planned.
- Step 3: the web page: live counters and per-second rate charts (traffic,
  drops by reason). Planned.
- Step 4: more data: settings and a conntrack summary (connections by state,
  top sources) as JSON. Planned.

The plan for steps 2–4 may change as we build.

---

## Step 1: `fw stats --json`

### Goal

A dashboard is a program that reads the firewall's counters many times a
second. Until now the only way to read them was `fw stats`, whose output is
meant for people:

```
non_ipv4          3
tcp               120
...
```

A program can parse that, but such parsing breaks quietly as soon as the
format changes (a wider column, an extra header line). This step adds an
output meant for programs: one JSON object per call, plus the timestamp a
reader needs to turn counters into rates.

### Concepts

**Counters vs rates.** Every value in the `stats` map is a *counter*: it
only goes up (until the firewall is reloaded, which recreates the map at
zero). A dashboard mostly wants *rates*, e.g. "SYNs dropped per second right
now". A rate comes from two snapshots:

```
rate = (count₂ − count₁) / (t₂ − t₁)
```

The precision of the rate depends on how precisely we know t₁ and t₂, the
moments the counters were *read*, not the moments a browser asked for them
(an HTTP request can wait in a queue for tens of milliseconds). So the
snapshot carries its own timestamp.

**Which clock: `CLOCK_MONOTONIC`.** Linux has several clocks.
`CLOCK_REALTIME` is wall-clock time; it can jump (NTP correction, manual
change, WSL resyncing with Windows after sleep), and a backwards jump would
give a negative rate. `CLOCK_MONOTONIC` counts time since boot and never
jumps backwards, so it's the correct clock for measuring intervals. It's
also the clock BPF programs read with `bpf_ktime_get_ns()` (the conntrack
timestamps), so all times in this project are on the same scale.

**JSON.** A text format every language can parse
(`json.loads` in Python, `JSON.parse` in JavaScript). Objects are
`{"key": value}`, numbers are plain digits.

**Why integers are safe here.** JSON itself has no size limit for numbers,
but JavaScript stores every number as a 64-bit float, exact only up to
2⁵³ ≈ 9·10¹⁵. Our largest values: `mono_ns` ≈ 10¹⁵ after 11 days of uptime,
2⁵³ after ~104 days; a packet counter would need 9·10¹⁵ packets. The
browser will only ever use *differences* of `mono_ns`, which stay small.
Python's `json` handles any size exactly.

### Files changed

| File | Change |
|---|---|
| `fw.c` | `cmd_stats(int json)`: reads all counters first, then prints text or JSON; `main` accepts `stats --json`; usage line updated |
| `tests/run.sh` | Section 19: JSON validity, same counters as the text output, monotonic timestamp, unknown option rejected |
| `README.md`, `docs/ARCHITECTURE.md`, `docs/GLOSSARY.md`, `docs/DECISIONS.md` | Usage, control-plane diagram, "JSON" entry, three decisions |

### Code walkthrough

Output format (one line, shown wrapped):

```json
{"mono_ns": 81234567890123, "stats": {"non_ipv4": 3, "tcp": 120, "udp": 0,
 "icmp": 2, ..., "syn_limited": 0, "halfopen_limited": 0}}
```

**Read everything, then print:**

```c
__u64 vals[STAT_MAX];
for (__u32 i = 0; i < STAT_MAX; i++) {
    if (bpf_map_lookup_elem(fd, &i, &vals[i])) {
        fprintf(stderr, ...);   // nothing on stdout yet
        ...
        return 1;
    }
}
```

The old version printed each counter as soon as it was read. With JSON
that's a problem: if lookup number 7 failed, stdout would hold half an
object, `{"mono_ns": ..., "stats": {"non_ipv4": 3, ...`, and the reader
would get a parse error with no hint of the real cause. Now a failure means
empty stdout + a message on stderr + exit code 1. Text mode gets the same
guarantee for free.

**Timestamp right after the reads:**

```c
struct timespec ts;
clock_gettime(CLOCK_MONOTONIC, &ts);
... ts.tv_sec * 1000000000ULL + ts.tv_nsec ...
```

`timespec` splits time into seconds + nanoseconds; we combine them into one
nanosecond count. `1000000000ULL` makes the multiplication 64-bit (with a
32-bit `int` constant it could overflow on some platforms).

The 15 lookups aren't one atomic snapshot: counters keep moving while we
read them (a few microseconds in total). For a dashboard refreshed every
second that error is negligible; an exact snapshot would need a different
map design (e.g. double buffering), which isn't worth it here.

**No escaping needed:**

```c
printf("%s\"%s\": %llu", i ? ", " : "", stat_names[i], ...);
```

JSON strings must escape `"` and `\`. Our keys are fixed C identifiers from
`stat_names[]`, so they never contain either; the comment in the code says
so, because anyone adding a key with such characters would need to add
escaping.

**Argument parsing:** `stats --json` is matched exactly (`argc == 3`);
anything else, like `stats --xml`, prints usage and exits 2, the same as
every other bad command.

### Design decisions

- **The dashboard asks `fw`, it doesn't open the maps itself.** A Python
  server could read `/sys/fs/bpf/xdp_fw/stats` directly (e.g. with
  `bpftool map dump -j` or a BPF library), but then the map layout and the
  counter names would exist in two places, and adding a counter would mean
  changing both. With `fw stats --json` only `fw.c`/`fw_common.h` know the
  layout. Cost: one process start per poll (~1–2 ms), fine at 1 Hz.
- **`bpftool map dump -j` rejected** for the same reason: it gives raw keys
  (indexes 0..14) and byte arrays, not names.
- **Nested `"stats"` object** rather than counters at the top level: later
  steps can add `"config"` or `"conntrack"` next to it without a reader
  confusing them with counters.
- **One line per object.** Lets a reader also stream many snapshots
  ("JSON Lines") if we ever add a `--watch` mode.

### Problems hit

None during this step.

### How to test it

```bash
make
sudo ./fw load veth0
sudo ./fw stats --json
# {"mono_ns": 81234567890123, "stats": {"non_ipv4": 0, "tcp": 0, ...}}
sudo ./fw stats --json | python3 -m json.tool      # pretty-printed; fails if invalid
sudo ./fw stats --xml; echo $?                     # usage, 2
sudo tests/run.sh                                  # section 19
```

Section 19 checks: exactly one line; valid JSON with exactly the keys
`mono_ns` and `stats`; the same counter names in the same order as the text
output; each value between a text snapshot taken just before and one taken
just after (counters can move in between because of background ARP/IPv6
traffic, so equality would be flaky); `mono_ns` grows between two calls.

### Viva / interview questions

1. **Why add a JSON mode instead of parsing the text output?** Text output
   is for people and may change; parsing it breaks silently. JSON is a
   stable, self-describing contract any language parses.

2. **Why does the snapshot include a timestamp?** Rates need the time
   between two *reads*. The reader's own request time includes queueing
   delays; the tool's timestamp is taken right after the reads.

3. **Why `CLOCK_MONOTONIC` and not `CLOCK_REALTIME`?** Realtime can jump
   (NTP, manual changes, WSL resync), giving wrong or negative rates.
   Monotonic never goes backwards and is what `bpf_ktime_get_ns()` uses.

4. **Why read all counters before printing?** So an error can't leave
   half a JSON object on stdout; the reader sees an empty output and a
   non-zero exit code instead of a confusing parse error.

5. **Is the snapshot consistent?** Not perfectly: counters change during
   the ~15 lookups. The skew is microseconds, negligible at 1 Hz. An exact
   snapshot would need e.g. double-buffered maps.

6. **Why can't the test compare JSON and text output for equality?**
   Background traffic (ARP, IPv6 router solicitations) can bump counters
   between the calls. It checks before ≤ json ≤ after instead.

7. **Any risk with 64-bit numbers in JSON?** JavaScript numbers are exact
   only up to 2⁵³. `mono_ns` passes that after ~104 days of uptime; the page
   only uses differences, and counters won't get near it.

8. **Why not let the dashboard read the pinned map directly?** It would
   duplicate the map layout and counter names; one source of truth
   (`fw_common.h` + `fw.c`) is easier to keep correct.

9. **What happens to the counters on `fw unload` + `fw load`?** The map is
   recreated at zero, so a rate computed across a reload would be negative.
   The dashboard must treat a decrease as a reset (step 2/3).
