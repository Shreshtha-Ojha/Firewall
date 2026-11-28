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
