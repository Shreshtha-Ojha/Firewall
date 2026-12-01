# Milestone 7: live web dashboard

**Status:** in progress.
- **Step 1: machine-readable counters (`fw stats --json`)**: done
  2026-12-01 (`tests/run.sh` section 19; full suite 136/136).
- **Step 2: dashboard server (`dashboard/server.py`)**: polls
  `fw stats --json` and pushes each snapshot to browsers (Server-Sent
  Events), localhost only. Written 2026-12-01, smoke-tested with a fake `fw`;
  `tests/run.sh` section 20 not yet run.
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

---

## Step 2: the dashboard server

### Goal

A browser can't run `fw` and can't read BPF maps. Something on the machine
has to read the counters and hand them to the page. This step adds that
piece: a small HTTP server that polls `fw stats --json` and **pushes** each
new snapshot to every open dashboard tab.

### Concepts

**HTTP in one paragraph.** A browser opens a TCP connection to a server and
sends a request (`GET /api/stats HTTP/1.1` + headers). The server answers
with a status line (`HTTP/1.0 200 OK`), headers (`Content-Type: ...`), a
blank line and the body. Normally the response then ends.

**Polling vs pushing.** The page could ask `/api/stats` every second
(polling). Each ask is a new request, and the page's timer and the
server's poll timer drift against each other, so the page sometimes gets
the same snapshot twice and sometimes skips one. Pushing inverts this: the
browser opens one request, and the server writes a new message into the
response each time it has new data.

**Server-Sent Events (SSE).** The standard, simple way to push from server
to browser over plain HTTP. The response has
`Content-Type: text/event-stream` and never ends; each message is a line
`data: <text>` followed by an empty line. Lines starting with `:` are
comments (ignored; we send one every 15 s as a *keepalive* so a dead
connection is noticed). In the browser:

```js
const es = new EventSource("/events");
es.onmessage = (e) => { const snap = JSON.parse(e.data); ... };
```

`EventSource` reconnects by itself if the server restarts. The alternative,
**WebSockets**, is two-way and needs a protocol upgrade and framing; we only
need one direction, so SSE is the simpler fit.

**Threads and a condition variable.** The server has to do two things at
once: poll `fw` on a timer, and keep any number of SSE responses open.
`ThreadingHTTPServer` handles each connection in its own thread; one more
thread runs the poller. They share the latest snapshot through a
`threading.Condition`:

- the poller takes the lock, stores the snapshot, increments `seq`, calls
  `notify_all()`;
- each SSE thread sleeps in `cond.wait_for(lambda: seq != seen, timeout)`,
  wakes when `seq` changes, sends the snapshot, remembers `seen = seq`.

A condition variable is "a lock + a way to sleep until another thread says
something changed". Without it, each SSE thread would have to check in a
busy loop or sleep a guessed amount.

**Why the server runs as root, and what that implies.** `fw` needs root to
open pinned maps, so the server does too. A root process reachable over the
network is a serious risk, so: it binds to `127.0.0.1` only (reachable from
this machine; WSL2 forwards it to the Windows browser at `localhost`), it
reads nothing from requests except the path, runs `fw` with a fixed
argument list (no shell, so no injection), and serves exactly one file.

### Files changed

| File | Change |
|---|---|
| `dashboard/server.py` (new) | Poller thread + HTTP handler: `/`, `/api/stats`, `/events` |
| `dashboard/index.html` (new) | Placeholder page: shows the raw stream (replaced in step 3) |
| `tests/run.sh` | Section 20; `curl` added to the required tools |

### Code walkthrough

**Snapshot format.** fw's JSON plus a sequence number:

```json
{"mono_ns": 3424919868931, "stats": {...}, "seq": 17}
{"error": "cannot open /sys/fs/bpf/xdp_fw/stats: No such file or directory", "mono_ns": 3425920113003, "seq": 18}
```

`seq` lets the page detect missed messages, and lets the SSE threads tell
"new snapshot" from "timeout". The error form is how the page will learn
"firewall not loaded" instead of seeing a dead stream. `mono_ns` of an error
snapshot comes from `time.monotonic_ns()`, the same `CLOCK_MONOTONIC` that
`fw` uses.

**Running fw safely:**

```python
r = subprocess.run([FW, "stats", "--json"], capture_output=True, text=True, timeout=5)
```

A list of arguments, not a string: no shell is involved, so nothing in it
can be interpreted as shell syntax. `timeout=5` means a hung `fw` can't
hang the poller forever. Every failure mode (non-zero exit, timeout,
missing binary, invalid JSON) becomes an error snapshot; the poller never
dies.

**Steady timer:**

```python
t0 = time.monotonic()
self.poll_once()
time.sleep(max(0.0, self.interval - (time.monotonic() - t0)))
```

Sleeping a fixed `interval` *after* each poll would make the period
interval + poll time (~1.002 s); subtracting the poll time keeps it at the
interval.

**One fw call per poll, however many tabs.** `fw` runs in the poller, not
in the request handlers. Ten open tabs cost the same as one.

**The SSE loop:**

```python
seen = 0
while True:
    seq, snap = self.poller.wait_newer(seen, KEEPALIVE_S)
    if seq == seen:
        self.wfile.write(b": keepalive\n\n")
    else:
        seen = seq
        self.wfile.write(f"data: {snap}\n\n".encode())
    self.wfile.flush()
```

Starting from `seen = 0` sends the latest snapshot immediately on connect,
so a new tab doesn't wait a full interval. When the tab closes, the next
write raises `BrokenPipeError`/`ConnectionResetError` and the thread ends;
the keepalive guarantees such a write happens within 15 s even when no
snapshots arrive. `snap` is produced by `json.dumps`, which never emits a
newline, so it fits on one `data:` line.

**`daemon_threads = True`.** SSE threads never finish on their own; daemon
threads don't keep the process alive, so Ctrl-C stops the server
immediately.

### Design decisions

- **Python standard library only** (`http.server`, `threading`,
  `subprocess`): nothing to install, ~150 lines, readable as course
  material. A framework (Flask, FastAPI) would add dependencies for three
  routes. `ThreadingHTTPServer` isn't built for heavy traffic, but a local
  dashboard has a handful of clients.
- **SSE over WebSockets:** one direction is enough; SSE is plain HTTP with
  built-in reconnect.
- **The server forwards raw counters; the page computes rates.** The page
  needs the raw values anyway (totals), and doing the subtraction in one
  place (the page) keeps the server trivial. The page must handle a counter
  going *down* (firewall reloaded) as a reset.
- **Localhost only, no `--bind` option.** Exposing a root process on the
  network should take a deliberate code change, not a flag.
- **Poll even when nobody is connected.** `fw stats` costs ~1–2 ms per
  second; skipping it would add start/stop logic for no real gain.

### Problems hit

- First draft: `/api/stats` would crash (`None.encode()`) if the very first
  `fw` call hung longer than the request's wait. Found by reading the code
  while writing the tests; it now answers `{"error": "no data yet"}`.

### How to test it

```bash
make
sudo ./fw load veth0
sudo dashboard/server.py                  # prints http://localhost:8080/
# in a browser (Windows browser works with WSL2): http://localhost:8080/
#   the placeholder page shows the snapshot, seq increasing every second
curl -s localhost:8080/api/stats          # one snapshot (no sudo needed: it's HTTP)
curl -sN localhost:8080/events            # a new "data:" line every second; Ctrl-C
sudo ./fw unload veth0                    # page/stream now show {"error": "cannot open ..."}
sudo tests/run.sh                         # section 20
```

Section 20 checks: the server listens on 127.0.0.1 only; `/api/stats`
returns a snapshot with `seq`, `mono_ns` and counters; `/events` delivers
≥ 3 snapshots in 1.5 s at a 0.2 s interval, with `seq` and `mono_ns`
increasing; `/` serves the page; unknown paths get 404; after
`fw unload` the snapshot carries the error and no counters.

### Viva / interview questions

1. **Why push (SSE) instead of having the page poll `/api/stats`?** One
   long-lived request instead of one per second; the page gets each
   snapshot exactly once, right when it exists, instead of drifting
   against the server's timer.

2. **What is the SSE wire format?** A `text/event-stream` response that
   never ends; each message is `data: ...` + a blank line; `:` lines are
   comments.

3. **SSE or WebSockets, and why?** SSE: data flows only server → browser,
   SSE is plain HTTP and `EventSource` reconnects automatically.
   WebSockets would only add complexity here.

4. **How does the poller wake every SSE thread exactly once per
   snapshot?** A condition variable plus a sequence number: waiters sleep
   until `seq` differs from the one they last sent; `notify_all()` wakes
   them all.

5. **How does the server notice a closed browser tab?** The next write
   fails with `BrokenPipeError`; the 15 s keepalive makes sure there is a
   next write even when nothing changes.

6. **The server runs as root. What limits the damage?** Bound to
   127.0.0.1; no request input used except the path; `fw` run with a fixed
   argv and no shell; one static file served; no write operations.

7. **Why does `fw` run in one poller thread instead of per request?** Cost
   independent of the number of tabs, and all tabs see the same
   snapshots.

8. **Why subtract the poll time from the sleep?** To keep the period at
   the interval instead of interval + work time.

9. **What happens on the page when the firewall is reloaded?** Counters
   restart at zero, so naive rates would go negative; the page must treat a
   decrease as a reset (step 3).

10. **Why are error snapshots better than closing the stream?** The page
    can show *why* there's no data ("firewall not loaded") and recovers by
    itself when the firewall comes back.
