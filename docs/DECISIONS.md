# Decision log

| Date | Decision | Reason |
|---|---|---|
| 2026-11-28 | Develop in generic XDP mode on WSL2 veth pairs; final benchmarks on native Linux | WSL2 has no native XDP support; generic mode understates XDP's advantage |
| 2026-11-28 | Test network = veth pair into netns `test`, recreated by `setup_net.sh` | Two-"host" setup on one machine; WSL restart wipes it |
| 2026-11-28 | Counters: shared `ARRAY` map + atomic add (not per-CPU yet) | Simplest correct option; revisit for high-rate benchmarks |
| 2026-11-28 | Parser honours variable IPv4 header length (IHL) | Assuming 20 bytes misparses packets with options and enables rule bypass |
| 2026-11-28 | Parser initially observe-only (`XDP_PASS` everything) | Validate parsing before trusting it with drop decisions |
| 2026-11-28 | Malformed packets passed (temporarily) | Avoid breaking traffic during development; dropping is the intended end state |
| 2026-11-28 | Program renamed `xdp_parse.c` → `xdp_fw.c`, single growing program | One program holds parser + rules; avoids duplicated parsing code |
| 2026-11-28 | Rules stored in BPF maps; default allow | Runtime rule changes without reload; default allow is safe while developing |
| 2026-11-28 | Address keys kept in network byte order | No per-packet byte swap; required bit order for LPM trie |
| 2026-11-28 | Source rules: LPM trie replaces exact-match hash map | /32 covers exact match; one lookup, clear precedence (longest prefix wins). Trie cost ≤ 32 steps, to be benchmarked |
| 2026-11-28 | Address rules checked before L4 parsing | Drop as early as possible to minimise per-packet cost under attack |
| 2026-11-28 | Port rules in a separate hash map keyed (proto, pad, dport) | Exact match → O(1); full multi-field classification not needed yet |
| 2026-11-28 | Rule tables combine by "any DROP drops"; source PASS only overrides source DROP | An exception to a subnet block shouldn't disable port rules |
| 2026-11-28 | Malformed packets now dropped (was passed) | Passing them lets truncated packets bypass port rules |
| 2026-11-28 | Non-first IP fragments passed without L4 inspection | Their "ports" are payload bytes; first fragment is still filtered |
| 2026-11-28 | Control tool uses a libbpf skeleton (BPF object embedded) | Self-contained binary, typed accessors |
| 2026-11-28 | Shared `fw_common.h` for map layouts | Kernel/user layout mismatch makes lookups silently miss |
| 2026-11-28 | Maps pinned under `/sys/fs/bpf/xdp_fw`, pin paths set by the loader | Separate CLI invocations must find the same maps; BPF code stays loader-agnostic |
| 2026-11-28 | Attach via netlink (`bpf_xdp_attach`) with `UPDATE_IF_NOEXIST`, not `bpf_link` | Attachment persists after the loader exits; never clobber an existing program |
| 2026-11-28 | `fw unload` removes pinned maps (rules are not persisted) | Predictable clean slate; persistence can come later |
| 2026-11-28 | CLI converts byte order once at rule entry; keys stored in packet format | Hot path never converts |
| 2026-11-28 | CLI normalises CIDR host bits (with a note) | Same matching, truthful listing, no duplicate-looking rules |
| 2026-11-28 | `fw add` uses `BPF_ANY` (insert or overwrite) | Re-adding with a new action is the usual intent |
| 2026-11-28 | Conntrack key normalised (smaller endpoint first) + `orig_is_lo` flag | One entry and one lookup for both directions |
| 2026-11-28 | Conntrack map is `LRU_HASH` | A full `HASH` rejects inserts, so a flood would block all new tracking |
| 2026-11-28 | Conntrack entries created only by TCP SYN without ACK, after rule checks | Stray or dropped packets can't fill the table |
| 2026-11-28 | `_Static_assert` on every shared key/value size | Hidden padding breaks the build instead of lookups |
| 2026-11-28 | Observe egress with a TC (`sched_cls`) program in the same object as XDP | XDP has no egress hook; same object = shared maps automatically |
| 2026-11-28 | Classic netlink TC (clsact + filter, fixed handle/priority), not TCX | Persists after loader exits like the XDP attach; unload removes only our filter |
| 2026-11-28 | `fw load` rolls back the XDP attach if TC attach fails | Never leave a half-loaded firewall |
| 2026-11-28 | Flags-only TCP state machine, 6 states, no sequence/window validation | Simple and sufficient for policy/SYN-flood work; spoofed RST is a known limitation |
| 2026-11-28 | Conntrack state updated with 32-bit CAS on a packed state word (BPF ISA v3) | XDP and TC update concurrently; lock-free and works on LRU maps |
| 2026-11-28 | Makefile is a prerequisite of build outputs | Flag changes must trigger a rebuild |
| 2026-11-28 | Inbound TCP must match a live connection or be a new SYN, else dropped | The stateful policy; blocks ACK scans and unsolicited packets |
| 2026-11-28 | Strict pickup (no adoption of mid-stream connections) | Loose pickup lets any ACK create state; cost: reload breaks open connections |
| 2026-11-28 | Per-state idle timeouts (30 s / 1 h / 60 s / 10 s), lazy expiry, shared `ct_timeout_s()` | Short half-open lifetime for floods; LRU bounds memory so no GC; kernel and CLI agree |
| 2026-11-29 | `fw del` takes the exact rule key, reuses `add`'s parsers, and fails with "no such rule" on ENOENT | Same normalisation as add; LPM delete is exact-match; a missing rule is usually a typo |
| 2026-11-29 | Add `docs/TROUBLESHOOTING.md`, organised by symptom, with counter-to-code mapping | Each drop exit bumps a distinct counter, so counters + tcpdump locate any failure; one place to look instead of searching every milestone's "Problems hit" |
| 2026-11-29 | Per-packet tracing behind a `.rodata` flag set by `fw load --debug` | Verifier removes dead branches on frozen constants: zero cost when off, no rebuild to switch; trade-off is a reload to toggle |
| 2026-11-29 | Drop IPv6 by default; runtime override `fw set ipv6 pass` via a pinned `config` array map with "0 = safe" (`CFG_IPV6_ALLOW`) semantics | No IPv6 parser, so passing it bypassed every rule; zero-filled map fails closed; runtime switch keeps rules and connections |
| 2026-11-29 | Optional loose pickup (`fw set pickup loose`, `CFG_CT_LOOSE`), strict default; adopt only ACK without SYN/RST, as ESTABLISHED; own counter `ct_adopted` | Survive reloads when needed without opening ACK scans by default |
| 2026-11-29 | `fw set` is table-driven (`settings[]`), value 0 = safe word | One code path for all runtime settings |
| 2026-11-29 | End-to-end test suite `tests/run.sh` asserting counter deltas; `tests/craft.py` for malformed frames; refuses stale `./fw` | One command to check every path; deltas show which check decided; no root-owned build files |
| 2026-11-29 | Per-source SYN rate limit with GCRA (one `__u64` TAT per source in an LRU hash, CAS-updated); default 100 SYN/s, burst 200 | Lock-free (no spin locks in LRU maps); per-source isolation; LRU survives spoofed floods; default-on via 0 = default |
| 2026-11-29 | SYN limit applies to SYN-without-ACK on ingress, after rules and before conntrack; dropped SYNs don't advance the TAT | Limited SYNs never create state; rule-dropped SYNs don't use tokens; behaviour is exactly "rate r" |
| 2026-11-29 | Numeric settings in `fw set`: 1..max, `default` (stored 0), `off` (`0xFFFFFFFF`); literal 0 rejected | Keeps "stored 0 = safe default" for numbers; avoids 0 meaning two things |
| 2026-11-29 | Every hping3 call in `tests/run.sh` uses an explicit, distinct source-port base | hping3's per-run base port can repeat; reused 4-tuples hit existing conntrack entries and made `ct_new` assertions flaky |
| 2026-11-29 | Per-source half-open cap (`halfopen-max`, default 256) counted in a `halfopen` LRU map; slot released exactly once via a `CT_HO_COUNTED` bit in the CAS-updated state word, or by the successful expiry delete | Bounds rate × timeout accumulation; the state CAS is the only place that can decide "left half-open" atomically |
| 2026-11-29 | Self-reset of a source's half-open count after ~32 s without reservations | LRU eviction has no callback, so leaks are unavoidable; the reset bounds them, erring towards allowing |
| 2026-11-29 | `ct_expired` counted only when this CPU's delete succeeds | Same exactly-once rule as the release |
| 2026-11-29 | Debug test expects the trace-call count from the compiled object, not the number of `DBG()` sites | Clang tail-merges identical trace paths |
| 2026-12-01 | SYN-flood demo (`demo/syn_flood.sh`) measures a legit client's connect success, not only counters; three scenarios (no-fw / fw / fw-multi), run with cookies on and off | Only a real client shows whether service survived; cookies off isolates the firewall, on shows real deployment; multi-source shows the limit of per-source defences |
| 2026-12-01 | Demo spoofs unused 10.0.0.x addresses with permanent fake ARP entries, not `--rand-source` | No backscatter onto real networks; without ARP entries a failed ARP deletes half-open requests (lab-only artifact) |
| 2026-12-01 | Demo sets `tcp_no_metrics_save=1` and waits for old SYN_RECV entries to drain; restores everything on exit | Otherwise the client becomes a "proven" peer and earlier scenarios leak into later ones |
| 2026-12-01 | Flood demo is not part of `tests/run.sh` | Slow, CPU-heavy and timing-dependent; the suite checks deterministic counter deltas |
| 2026-12-01 | `fw load` mounts bpffs at `/sys/fs/bpf` if it isn't mounted (checked with `statfs` / `BPF_FS_MAGIC`) | WSL restarts can leave it unmounted; the error from libbpf is misleading; bpftool does the same |
| 2026-12-01 | Keep per-source limits as default defence and rely on SYN cookies as backstop; no global cap yet | Measured: per-source limits fully protect against one source but N spoofed sources get N× the allowance |
| 2026-12-01 | Dashboard reads data through `fw stats --json` (one JSON object per line), not by opening maps itself | One place knows map layouts and counter names (`fw.c` + `fw_common.h`); the dashboard stays a plain consumer in any language |
| 2026-12-01 | `fw stats --json` carries a `mono_ns` (CLOCK_MONOTONIC) timestamp and nests counters under `"stats"` | Rates = Δcount/Δmono_ns use the reader-independent clock; nesting leaves room for more fields without breaking readers |
| 2026-12-01 | `fw stats` reads every counter before printing anything | An error yields empty output, never half a JSON object |
| 2026-12-01 | Dashboard server in Python stdlib (`ThreadingHTTPServer`), one poller thread running `fw stats --json`, snapshots pushed with SSE | No dependencies; one fw call per interval regardless of tabs; SSE is one-way plain HTTP with auto-reconnect (WebSockets unnecessary) |
| 2026-12-01 | Dashboard server binds 127.0.0.1 only, no bind option, fixed fw argv without a shell | It runs as root; network exposure should need a code change |
| 2026-12-01 | fw failures become `{"error": ...}` snapshots instead of ending the stream | The page can show why there's no data and recovers automatically |
| 2026-12-01 | Server forwards raw counters; the page computes rates and handles resets | Keeps the server trivial; rates and totals both needed in the page |
| 2026-12-01 | Dashboard page is hand-written SVG + inline JS, no chart library or external files | Works offline; no third-party code in a page served by a root process; small enough to study |
| 2026-12-01 | Page shows exact drops/s (hero) and a drops-by-reason chart; no total packet rate | Every drop path bumps exactly one drop counter; protocol counters miss source-rule and malformed drops, so their sum would be a wrong total |
| 2026-12-01 | Rates computed in the page from fw's `mono_ns`; a counter decrease = reset → gap in the lines | Reloads recreate maps at zero; gaps avoid fake slopes and negative rates |
| 2026-12-01 | Chart colours: fixed slot order validated for colour-vision deficiency; legend with values + table so colour never carries meaning alone | Accessibility; four light-mode colours are under 3:1 contrast |
| 2026-12-01 | `fw list --json` built from the same `list_*` functions as the text output, writing to a `FILE *` (stdout or `open_memstream`) | Text and JSON can't drift; JSON printed only when complete |
| 2026-12-01 | JSON settings carry the effective value + `default` flag + human `text`, not the stored 0/0xFFFFFFFF encoding | Consumers don't need to know the internal "0 = default" convention |
| 2026-12-01 | Dashboard stays read-only (no buttons to change settings) | A root process executing HTTP-supplied commands needs auth/CSRF/validation; out of scope |
| 2026-12-01 | `demo/traffic.sh` for dashboard viewing: varied traffic + periodic short flood, never touches the firewall; page hints at it after 10 s of all-zero rates | An idle lab shows only zeros, which looked like a bug twice; reloading (as syn_flood.sh does) would break the history |
| 2026-12-01 | `fw ct --json` prints a summary (by state, top 5 initiators with half-open/counted), aggregated in C with an open-addressing table; full table stays text-only | Up to 65,536 entries/s as JSON would be MB/s; the summary is bytes |
| 2026-12-01 | C aggregation tested without root via `#define`-redirected BPF calls and a Python reference on random tables | Map-reading code is otherwise only testable as root; random tables cover ties and timeout edges |
| 2026-12-01 | Order of work: roadmap milestones 8–10 first, optional improvements (global cap, XDP SYN cookies, IPv6, TCP sequence checks, persistence) afterwards | User's decision: complete the planned project first |
| 2026-12-01 | Attack demo keeps the firewall loaded and switches limits with `fw set`; cookies off until the last phase; listener restarted once (phase 3), stated in the caption | Continuous dashboard history; each layer visible on its own; avoids a ~1 min wait for queued half-opens to expire |
| 2026-12-01 | Half-open cap also applies to an initiator's SYN on an existing, uncounted half-open entry (count it now or refuse the SYN), checked before the entry is refreshed | Entries created while the cap was off otherwise bypass it forever; found by the attack demo turning protection on mid-flood |
| 2026-12-04 | `demo/record.sh` wraps setup + dashboard + demo; each script undoes only what it did itself | One command to record; the demo stays usable alone; nested scripts can't unload each other's firewall |
| 2026-12-04 | Benchmark rivals get their best normal setup: blocklist and SYN limit in `raw` (before conntrack), nft blocklist as a set, iptables as plain rules | A comparison against a slow configuration proves nothing; remaining differences are listed in milestone 9 |
| 2026-12-04 | CPU cost per packet is measured only in scenarios without the user's download | Softirq time can't be split between attack and download traffic |
| 2026-12-04 | Benchmark removes its netfilter connections and empty iptables tables after each run | Otherwise one run changes the next one's result |
| 2026-12-04 | Benchmark timing uses `/proc/uptime`, not `date` | WSL2 steps the wall clock back ~1.4 s every ~32 s, which corrupted short runs |
| 2026-12-04 | Benchmark results quote the range of runs next to the median, and claims are limited to differences whose ranges don't overlap | Three runs on a laptop CPU vary a lot; the XDP vs nftables gap with one rule isn't settled by this data |
