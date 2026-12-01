# Milestone 7: live web dashboard

**Status:** done (2026-12-01).
- **Step 1: machine-readable counters (`fw stats --json`)**: done
  2026-12-01 (`tests/run.sh` section 19; full suite 136/136).
- **Step 2: dashboard server (`dashboard/server.py`)**: polls
  `fw stats --json` and pushes each snapshot to browsers (Server-Sent
  Events), localhost only. Done 2026-12-01 (`tests/run.sh` section 20;
  full suite 142/142).
- **Step 3: the dashboard page (`dashboard/index.html`)**: status, headline
  figures, drops-by-reason and traffic charts (last 60 s), full counter
  table. Written 2026-12-01; checked in the browser against simulated data
  and the real firewall (hping3 flood: ~350K SYN/s shown as dropped by the
  SYN rate limit; reloads shown as gaps; unload shown as "Firewall not
  loaded"). Done (`tests/run.sh` section 20; full suite 143/143).
- **Step 4a: settings and rules (`fw list --json`) on the page**, plus
  `demo/traffic.sh` and a no-traffic hint: done 2026-12-01 (`tests/run.sh`
  section 21; full suite all passed: 147 checks, first recorded here as
  "148/148" from a miscount, corrected 2026-12-01; page checked live with
  traffic.sh).
- **Step 4b: connection-tracking summary (`fw ct --json`) on the page**:
  done 2026-12-01; aggregation checked against a Python reference on 200
  random tables (`tests/run.sh` section 22; full suite 151/151).

The plan was followed; step 4 was split into 4a and 4b to keep steps small.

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

---

## Step 3: the dashboard page

### Goal

Turn the stream of snapshots into something a person understands at a
glance: is the firewall up, how much is it dropping right now and why, what
traffic is flowing, and what do all the counters say.

### Concepts

**From counters to rates (in the browser).** Each SSE message is a snapshot
of counters. The page keeps the previous good snapshot and computes, for
every counter,

```
rate = (count_now − count_prev) / ((mono_ns_now − mono_ns_prev) / 10⁹)
```

i.e. events per second over the last interval, using the timestamps from
`fw` (step 1), not the browser's clock.

**Resets and gaps.** Three things break the "previous snapshot" chain:

| Event | How the page detects it | What it does |
|---|---|---|
| Firewall reloaded | a counter is *smaller* than before (maps restart at 0) | inserts a gap, shows "Counters reset at …" |
| Firewall unloaded | snapshot has `error` | status "Firewall not loaded", gap, forgets the previous snapshot |
| Server gone | `EventSource` `onerror` | status "Disconnected…", gap; `EventSource` reconnects by itself |

A *gap* is a marker in the history; the chart lifts the pen there, so the
line breaks instead of drawing a fake slope across the outage. Without the
reset check, a reload would produce one hugely negative rate.

**Which numbers can honestly be summed.** In `xdp_fw.c` every `XDP_DROP`
increments **exactly one** of `syn_limited`, `halfopen_limited`,
`ct_invalid`, `dropped`, `ipv6_dropped`, `malformed`. Their sum is
therefore the exact drop rate (the hero figure), and the chart can show the
split by reason. Packet *classes* are different: a packet dropped by a
source rule increments only `dropped` (it's dropped before L4 parsing) and a
malformed one only `malformed`. So "TCP + UDP + ICMP + other" is not the
total packet rate, and the page says so under the traffic chart instead of
showing a total that's subtly wrong. (A real total would need one more
counter incremented on every packet; that's a kernel change for later, if
needed.)

**Chart design rules used** (from the project's data-visualisation
guidelines):

- **Form follows the job.** The headline question "how much is being dropped
  right now" is one number, so it's a big figure (the *hero*), not a chart.
  Change over time → line charts. Exact values of 15 counters → a table.
- **One y-axis per chart.** Drops and traffic differ in scale and meaning,
  so they get separate charts, never two scales on one plot.
- **Colour by identity, in a fixed order.** Each series has a fixed colour
  slot; series are never recoloured. The slot order was chosen so that
  neighbouring colours stay distinguishable under colour-vision deficiency
  (CVD). This was checked with a validator, not by eye: worst adjacent
  CVD ΔE 11.8 (light) / 10.1 (dark), target ≥ 8.
- **Never colour alone.** Every chart has a legend with the current value
  next to each name; all values are also in the table. This matters because
  four of the light-mode colours have less than 3:1 contrast against white.
- **Quiet chrome.** 2 px lines, 1 px solid grid lines, no fills, text in
  text colours (never in the series colour).
- **Hover and keyboard.** A crosshair snaps to the nearest snapshot and a
  tooltip lists every series at that moment (values first). The chart is
  focusable: Tab to it, ← / → to move, Esc to close. Tooltips are an extra,
  never the only way to see a value.
- **Dark mode** uses its own colour steps for the dark background (selected,
  not inverted), following the OS setting.

### Files changed

| File | Change |
|---|---|
| `dashboard/index.html` | Rewritten: the real dashboard (inline CSS + JS, no external files) |
| `tests/run.sh` | Section 20: the page must list every counter `fw stats` prints |

### Code walkthrough

**Series definitions** are data, so adding a counter means adding a row:

```js
const DROPS = [
  { label: "SYN rate limit", keys: ["syn_limited"], color: "--s1" },
  ...
];
const TRAFFIC = [
  { label: "TCP", keys: ["tcp"], color: "--s1" },
  { label: "Other", keys: ["non_ipv4", "other_l4", "fragment"], color: "--s4" },
];
```

A series can sum several counters (`Other`). `color` names a CSS variable,
so light/dark switching happens in CSS only.

**Snapshot handling (`onSnapshot`)**, the core of the page:

```js
const reset = dt <= 0 || COUNTERS.some(([k]) => stats[k] < prev.stats[k]);
if (reset) history.push({ t, gap: true });
else history.push({ t, rates });         // rates[k] = Δcount / Δt
history = history.filter(p => p.t >= t - WINDOW_NS);   // keep 60 s
```

`mono_ns` arrives as a JavaScript number (a double). Doubles are exact
integers only up to 2⁵³; above that (after ~104 days of uptime) the last
few nanoseconds get rounded. Rates use differences of ~10⁹ ns, so an error
of a few ns doesn't matter.

**One persistent `<svg>` per chart.** The first version recreated the
`<svg>` element on every update. Keyboard focus lives on an element, so a
keyboard user would have lost focus every second. Now `makeChart()` creates
the element once and attaches the listeners once, and `renderChart()` only
replaces its children. The chart state (`c.pointerX` for the mouse,
`c.fromEnd` for the keyboard) lets the tooltip stay on the same spot or
snapshot across redraws.

**Nice axis ticks:**

```js
const raw = max / 4, p = 10 ** Math.floor(Math.log10(raw));
const step = [1, 2, 2.5, 5, 10].map(m => m * p).find(s => s >= raw);
```

Aim for ~4 intervals, rounded up to 1, 2, 2.5 or 5 × a power of ten, so
ticks read 0 / 100K / 200K / 300K / 400K rather than 0 / 97,312 / ....

**No `innerHTML` with data.** Everything that comes from the server
(counter values, the error message) is inserted with `textContent` via the
`el()` helper. The error text is `fw`'s stderr; if it were inserted as HTML,
a crafted string could inject markup. The only `innerHTML` is the fixed
status-icon SVG written in the page itself.

### Design decisions

- **Hand-written SVG instead of a chart library** (Chart.js, D3): no
  external files (the page works offline and from a root-owned server with
  no internet access), ~150 lines of chart code that can be read as course
  material, full control over the design rules above. Cost: no zoom or pan.
- **60-second window, rates per poll interval.** Matches the "what is
  happening now" job. Longer history would need storage on the server (a
  ring buffer); not needed for a live view.
- **Drops chart first, hero = drops/s.** For a firewall, *what is being
  stopped and why* is the main question; traffic is context.
- **No fake total packet rate**; the note under the traffic chart explains
  why (see Concepts).
- **Status uses icon + label + colour**, never colour alone.

### Problems hit

- Focus loss on every redraw (see the walkthrough); found while reviewing
  the keyboard path, before the first run.
- **Stale numbers after a disconnect** (seen in the first real screenshot):
  the status said "Disconnected" but the tiles still showed the last values.
  A number the page can no longer vouch for must not be shown; `onerror`
  now re-renders with no data, so tiles and table show "–".
- **The wrong series looked active when all lines were at 0**: lines drawn
  later cover earlier ones, so Malformed (drawn last) appeared to be the only
  line. Series are now painted in reverse, so slot 1 (SYN rate limit / TCP)
  is on top.
- **Axis labels lied for small values** (second screenshot): ticks at
  0.25 / 0.75 were printed as "0.3" / "0.8", because `fmt()` shows one
  decimal. Below 1 the tick steps are now only 1, 2 or 5 × a power of ten,
  which one decimal always shows exactly. Lesson: a label must match the
  position it marks; test the formatter on the tick values it will get.
- **Legend showed "— –"** (colour key + "–" placeholder) when there was no
  value; the value is now omitted instead. Also "syn rate limit" (a
  lowercased label) became "main reason: SYN rate limit", and "25.0K"
  became "25K".
- **"All zeros" is not a bug:** with the firewall loaded and no traffic on
  veth0, every counter is 0. Generate traffic from the netns, e.g.
  `sudo ip netns exec test ping -i 0.2 10.0.0.1` and
  `sudo ip netns exec test timeout 15 hping3 -S --flood -a 10.0.0.100 -p 9000 10.0.0.1`.
  (`demo/syn_flood.sh` unloads the firewall when it ends, so the page then
  shows "Firewall not loaded".)
- Couldn't screenshot the page in WSL: the bundled headless Chrome needs
  `libnss3` and friends, which aren't installed. The visual check is done
  in the Windows browser instead, first against a fake `fw` that simulates a
  periodic flood, then against the real firewall: during an
  `hping3 --flood` the SYN-rate-limit line reached ~350K drops/s; the
  firewall reloads made by `tests/run.sh` appeared as gaps in the lines, and
  its final unload as "Firewall not loaded" with fw's error message.

### How to test it

```bash
sudo ./fw load veth0
sudo dashboard/server.py                     # open http://localhost:8080/
# other terminals: some traffic, then a flood
sudo ip netns exec test ping -i 0.2 10.0.0.1
sudo ip netns exec test timeout 15 hping3 -S --flood -a 10.0.0.100 -p 9000 10.0.0.1
# or the full demo (reloads the firewall between scenarios, unloads it at the end):
sudo demo/syn_flood.sh --duration 20
```

Expected: status "Live"; during the flood the hero figure jumps to hundreds
of thousands per second, "mostly SYN rate limit (≈ 99 %)", and the
drops chart shows the SYN-rate-limit line rising with a small half-open-cap
line; the TCP line in the traffic chart rises at the same time. The demo
unloads and reloads the firewall between scenarios, so you'll also see
"Firewall not loaded" and "Counters reset at …" with gaps in the lines.
Hover a chart, or Tab to it and use ← / →, to read exact values.

`sudo tests/run.sh` (section 20) checks that the page lists every counter.

### Viva / interview questions

1. **How does the page turn counters into rates?** Difference of two
   consecutive snapshots divided by the difference of their `mono_ns`
   timestamps.

2. **How do you detect a firewall reload in the data?** A counter goes
   down; counters only increase while the maps live, and a reload recreates
   them at zero.

3. **Why break the line instead of connecting across an outage?** A
   connecting line would invent values for a period with no data and, at a
   reset, show a false slope.

4. **Why is "dropped per second" exact but "packets per second" not?**
   Every drop path increments exactly one drop counter; but some dropped
   packets (source rule, malformed) never get a protocol counter, so
   summing protocol counters undercounts.

5. **Why two charts instead of one with two y-axes?** Dual axes invent
   visual correlations through an arbitrary choice of scales; separate
   charts with one axis each don't.

6. **How did you make the colours safe for colour-blind readers?** A fixed
   slot order validated by a script that simulates colour-vision deficiency
   and checks the distance between adjacent colours; plus legends, values
   in text, and a table, so colour never carries meaning alone.

7. **Why must chart elements persist between updates?** Keyboard focus and
   hover state belong to DOM elements; recreating them every second resets
   focus and makes the chart unusable with a keyboard.

8. **Why `textContent` and not `innerHTML`?** Values and error messages
   come from outside the page; `textContent` can never be interpreted as
   markup or script.

9. **Why no chart library?** Offline, no third-party code in a page served
   by a root process, and the code is small enough to study.

10. **What would you need for a 24-hour history?** Server-side storage of
    snapshots (a ring buffer or time-series DB) and downsampling; the page
    only keeps 60 s in memory.

---

## Step 4a: settings and rules on the page

### Goal

Counters say *what happened*; they don't say *under which configuration*.
"380K SYNs/s dropped by the rate limit" means something different at
`syn-rate 100` than at `syn-rate 10`. This step puts the firewall's current
settings and rules next to the charts.

### Concepts

**Same pattern as step 1.** `fw list` gets a `--json` mode, the server runs
it on every poll and adds the result to the snapshot, the page renders it.
No new mechanism, which is the point of having built the pipeline once.

**`open_memstream()`.** A C library function that returns a `FILE *`
whose output goes into a growing memory buffer instead of a file. The
`list_*` helpers write with `fprintf(out, ...)`: given `stdout` they print
the familiar text, given a memstream they build JSON in memory. `fw list
--json` prints the buffer only if every map read succeeded, so (as with
`fw stats --json`) a failure never produces half a JSON object.

**Effective value vs stored value.** The `config` map stores `0` for
"built-in default" and `0xFFFFFFFF` for "off" (milestone 6). A program
reading the JSON shouldn't need to know that encoding, so JSON gives the
*effective* value (`100`, not `0`), a separate `"default": true`, and
`"off"` as a string.

### Files changed

| File | Change |
|---|---|
| `fw.c` | `list_src_rules/list_port_rules/list_settings(FILE *out, int json)`; `cmd_list(int json)` builds JSON in a memstream; `main` accepts `list --json`; usage. Rule-list iteration errors now also set the exit code (before: message only) |
| `dashboard/server.py` | `run_fw()` helper; each poll also runs `fw list --json` → `"config"` (or `"config_error"`) |
| `dashboard/index.html` | "Settings and rules" card; re-rendered only when the config changes |
| `tests/run.sh` | Section 20: snapshot has `config`; new section 21 |

### Code walkthrough

JSON shape (one line, shown wrapped):

```json
{"settings": [{"name": "ipv6", "value": "drop", "default": true, "text": "drop"},
              {"name": "syn-rate", "value": 50, "default": false, "text": "50 SYN/s per source"},
              {"name": "halfopen-max", "value": "off", "default": false, "text": "off (no limit)"}, ...],
 "src_rules": [{"prefix": "10.9.0.0/16", "action": "drop"}],
 "port_rules": [{"proto": "udp", "port": 5353, "action": "drop"}]}
```

`settings` is an array, not an object, to keep `fw`'s order. `text` is the
same human text as `fw list`, so the page and the CLI always agree.

```c
FILE *m = open_memstream(&buf, &len);
fprintf(m, "{");
int rc = list_settings(m, 1);
...
fclose(m);                    // finalises buf and len
if (!rc)
    fwrite(buf, 1, len, stdout);
free(buf);
```

`buf` and `len` are only valid after `fclose()` (or `fflush()`); the
buffer belongs to us and must be `free()`d.

**Server: one helper for every `fw ... --json` call.**

```python
def run_fw(*args):            # -> (parsed JSON, None) or (None, error text)
```

If `fw stats` fails, the snapshot is an error snapshot as before (and `fw
list` isn't tried: same cause). If only `fw list` fails, the counters are
still delivered, with `"config_error"`.

**Page: skip identical redraws.** The config rarely changes, but arrives
every second. `renderConfig()` compares the JSON text with what it last
drew and does nothing when equal, so the card doesn't flicker and text
selection in it survives.

### Design decisions

- **One memstream instead of two code paths.** The text and JSON outputs
  come from the same loop over the same maps, so they can't drift apart.
- **Effective values in JSON**, encoding details hidden (see Concepts).
- **Poll `fw list` every second** like the stats, instead of a slower
  timer: one more ~1 ms process start, and a `fw set` shows up on the page
  within a second.
- **Read-only page.** Changing settings from the browser would mean a root
  process accepting commands over HTTP (authentication, CSRF protection,
  input validation). Out of scope; the page tells you the CLI command.

### Problems hit

- **"Only zeros" again.** For the second time the page was opened with the
  firewall loaded and no traffic on veth0, and looked broken. Two fixes:
  `demo/traffic.sh` generates continuous, varied traffic from the netns
  (ping 5/s, a TCP connection attempt and a UDP datagram every second, and a
  4 s SYN flood from spoofed 10.0.0.100 every 20 s) **without** touching the
  firewall, so the history stays continuous; and the page itself now says
  "No traffic on veth0 for N s. Generate some with: sudo demo/traffic.sh"
  when every rate has been 0 for 10 s. Lesson: an empty state should explain
  itself; a screen of zeros is indistinguishable from a broken pipeline.
- Testing the nested `python3 -c` inside `sh -c` in `tests/run.sh` (three
  levels of quoting) before it ever runs as root: the section was extracted
  and run against a stub `fw` that prints the expected JSON, which caught
  nothing this time but makes a quoting mistake cheap to find.

### How to test it

```bash
make
sudo ./fw load veth0
sudo ./fw list --json | python3 -m json.tool
sudo ./fw add src 10.9.0.0/16 drop && sudo ./fw set syn-rate 50
sudo dashboard/server.py           # page: card "Settings and rules" shows both within ~1 s
sudo demo/traffic.sh               # another terminal: counters and charts move
sudo tests/run.sh                  # sections 20 and 21
```

### Viva / interview questions

1. **Why put settings on a monitoring page at all?** Counters only mean
   something relative to the configuration that produced them.

2. **What does `open_memstream` give you here?** One set of functions that
   can print either to the terminal or into a buffer, so JSON can be held
   back until it's known to be complete.

3. **Why does JSON show `100` when the map stores `0`?** The `0 = default`
   encoding is an internal detail for safe defaults; consumers get the
   effective value plus a `default` flag.

4. **Why is `settings` an array rather than an object?** To keep `fw`'s
   order and allow per-setting fields (`default`, `text`) without special
   cases.

5. **Why doesn't the page offer buttons to change settings?** It would turn
   a read-only root process into one that executes commands from HTTP
   requests: authentication, CSRF and validation would all be needed.

6. **Why skip re-rendering an unchanged config?** Avoids DOM churn every
   second, keeps text selectable, no flicker.

---

## Step 4b: connection-tracking summary

### Goal

The counters say how many SYNs were dropped; they don't say what the
connection table looks like *right now*: how full it is, how many
connections are stuck half-open, and **who** holds them. That is the view
you want during a SYN flood: "10.0.0.100 holds 256 half-open connections,
which is exactly its cap".

### Concepts

**Summarise where the data is.** The conntrack map holds up to 65,536
entries. Printing all of them as JSON every second would be several MB/s
through a pipe, a parser and an SSE stream, just to be counted again in
the browser. So `fw ct --json` does the counting in C and prints a few
hundred bytes. General rule: move the computation to the data, not the
data to the computation.

**Open-addressing hash table.** To count connections *per source address*
we need a map from address → counters. C has no built-in dictionary, so we
use the simplest correct one: an array of slots; hash the address to a
slot; if it's taken by another address, try the next slot (*linear
probing*). With at most 65,536 distinct sources and 131,072 slots the table
is never more than half full, so probes stay short and a free slot always
exists. The hash is Knuth's multiplicative hash: multiply by 2654435761
(≈ 2³² / golden ratio) and keep the low bits; it spreads consecutive
addresses (10.0.0.1, 10.0.0.2, ...) across the table.

**Top-N by insertion.** Sorting all sources to take the first 5 is
wasteful. Instead keep a sorted array of at most 5; for each source, find
its position from the end and shift the rest down (dropping the 6th).
That's O(sources × 5).

**Three different "half-open" numbers per source:**

| Field | Meaning |
|---|---|
| `halfopen` | its entries currently in SYN_SENT or SYN_RECV |
| `counted` | its entries carrying `CT_HO_COUNTED`, i.e. charged against its `halfopen-max` cap (only connections initiated from outside are) |
| cap | the `halfopen-max` setting, from `fw list --json` |

The page shows `counted / cap` and flags a source "at cap" (icon + label).

**Expired entries are separate.** Conntrack expiry is lazy (milestone 5):
an entry past its timeout stays in the map until a packet touches it or the
LRU evicts it. Counting those as live would overstate the table, so they
are reported as `expired` and left out of everything else, using the same
`ct_timeout_s()` as the kernel.

### Files changed

| File | Change |
|---|---|
| `fw.c` | `cmd_conntrack_json()`: one pass over the map, per-state counts, per-source aggregation (`agg_slot()`, `src_before()`), top 5; `main` accepts `ct --json`; usage |
| `dashboard/server.py` | Each poll also runs `fw ct --json` → `"conntrack"` (or `"conntrack_error"`) |
| `dashboard/index.html` | "Connection tracking" card: fill level, connections by state (bars), top initiators with `counted / cap` |
| `tests/run.sh` | Section 20: snapshot has `conntrack`; new section 22 |

### Code walkthrough

JSON shape (one line, wrapped):

```json
{"mono_ns": N, "capacity": 65536, "total": 5, "expired": 0,
 "by_state": {"SYN_SENT": 5, "SYN_RECV": 0, "ESTABLISHED": 0, "FIN_WAIT": 0, "CLOSED": 0},
 "top_sources": [{"addr": "10.0.0.4", "conns": 5, "halfopen": 5, "counted": 5}]}
```

**The probe loop:**

```c
__u32 i = (addr * 2654435761u) & (AGG_SLOTS - 1);
while (tab[i].used && tab[i].addr != addr)
    i = (i + 1) & (AGG_SLOTS - 1);
```

`& (AGG_SLOTS - 1)` is `% AGG_SLOTS` for a power of two (a
`_Static_assert` enforces that); it also makes the probe wrap around the
end of the array.

**Top-N insertion:**

```c
int pos = ntop;
while (pos > 0 && src_before(&tab[i], &top[pos - 1]))
    pos--;                                   // walk up while we beat the one above
if (pos >= CT_TOP_N) continue;               // not in the top 5
memmove(&top[pos + 1], &top[pos], (last - pos) * sizeof(top[0]));
top[pos] = tab[i];
```

`src_before()` orders by connections, then half-open, then address, so
ties always come out in the same order (otherwise the page's table would
shuffle every second).

**Entries vanishing mid-iteration.** Between `get_next_key` and
`lookup_elem` the kernel may delete an entry (expiry, LRU eviction). The
lookup then fails and the entry is skipped; iteration continues from the
key we already have. Same pattern as the text `fw ct`.

**Testing without root.** The C was compiled into a harness with the three
BPF calls (`bpf_obj_get`, `bpf_map_get_next_key`, `bpf_map_lookup_elem`)
redirected by `#define` to a fake in-memory table, and its output compared
with a Python reference implementation on 200 random tables (states,
counted bits, idle times around each timeout, ties). Then `tests/run.sh`
checks it on the real map.

### Design decisions

- **Summary only in JSON;** the full table stays in the text `fw ct`.
  A consumer that wants every connection can parse that or we add a
  separate option later.
- **"Source" = initiator**, not "lo"/"hi" of the normalised key: that's the
  side that opened the connection, and the side the half-open cap is about.
- **Top 5, fixed.** Enough to spot a flooder; a fixed small number keeps the
  JSON and the page bounded.
- **One full scan per second.** 65,536 entries × 2 syscalls is tens of ms
  at worst. `bpf_map_lookup_batch()` could do it in a few syscalls; not
  needed at this size and rate.
- **Bars for states, one colour.** States are categories of *one* measure
  (a count), so they get one colour with the value printed at the bar end;
  colour-coding each state would suggest five different series.

### Problems hit

None; this step was test-driven against the reference before the first
root run.

### Live check (2026-12-01)

With `demo/traffic.sh` running, the card showed exactly what the traffic
should produce:

- **10.0.0.100** (the spoofed flooder): 256 connections, 256 half-open,
  `256 / 256 ▲ at cap`. Its later SYNs show up in the counters as
  `halfopen_limited` (1,122 at the time, besides 4.09M `syn_limited`).
- **10.0.0.2**: 10 connections, all CLOSED: traffic.sh's once-a-second
  attempts to port 9000, where nothing listens, so the host answers RST and
  the entry goes to CLOSED with its 10 s timeout. 10 s × 1/s = 10.
- **"25 expired, awaiting removal"**: older CLOSED entries past their
  timeout, still in the map because expiry is lazy.

### How to test it

```bash
make
sudo ./fw load veth0
sudo ./fw ct --json | python3 -m json.tool
sudo dashboard/server.py              # http://localhost:8080/
sudo demo/traffic.sh                  # another terminal
```

Expected on the page during traffic.sh's flood: "Connection tracking"
shows ~256 entries in SYN sent, and the top initiator 10.0.0.100 with
`256 / 256` and the "at cap" flag; 10.0.0.2 below it with its few
connections from the TCP attempts. `sudo tests/run.sh` section 22 checks an
empty table and 5 spoofed half-open connections exactly.

### Viva / interview questions

1. **Why does `fw` aggregate instead of sending the whole table?** Up to
   65,536 entries per second would be megabytes of JSON; the summary is a
   few hundred bytes. Move computation to the data.

2. **How does linear probing find a free slot, and why is that
   guaranteed here?** It tries consecutive slots after the hashed one; the
   table has twice as many slots as possible sources, so it's at most half
   full.

3. **Why multiply by 2654435761?** Multiplicative hashing with a constant
   near 2³²/φ spreads nearby keys (consecutive IPs) across the table.

4. **How do you get the top 5 without sorting everything?** Insertion into
   a 5-element sorted array: O(n·k) with k = 5.

5. **Why a deterministic tie-break?** So equal sources don't swap places on
   every refresh.

6. **What's the difference between `halfopen` and `counted`?** State vs
   accounting: `counted` entries are the ones charged against the cap
   (externally initiated, still half-open).

7. **Why exclude expired entries?** Lazy expiry leaves dead entries in the
   map; counting them would overstate load. Same timeout function as the
   kernel.

8. **How did you test map-reading code without root?** Redirected the BPF
   calls to a fake table with `#define` and compared against a Python
   reference on random inputs.

9. **What could happen between `get_next_key` and `lookup_elem`?** The
   kernel can delete the entry; the lookup fails and the entry is skipped.
