# Project: Stateful Firewall using eBPF + XDP

Goal: a high-performance stateful firewall in eBPF/XDP, benchmarked against iptables/nftables.

## Environment
- WSL2 on Windows, kernel 6.6 (microsoft-standard-WSL2), BTF available at /sys/kernel/btf/vmlinux
- Toolchain: clang/llvm, libbpf-dev, bpftool built from source
- Compile: clang -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu -c <file>.c -o <file>.o
- XDP runs in GENERIC mode only (xdpgeneric) on veth pairs; native XDP not available in WSL
- Test network: namespace "test", veth0 (10.0.0.1, host side) <-> veth1 (10.0.0.2, in netns test).
  This is lost on WSL restart and must be recreated.

## Roadmap
1. Toolchain + first XDP packet counter (DONE)
2. Safe packet parsing: Ethernet -> IPv4 -> TCP/UDP (verifier-safe bounds checks)
3. Stateless rules (IP/port/protocol) stored in BPF maps, changeable at runtime
4. User-space control CLI (libbpf) to add/remove/list rules and read stats
5. Connection tracking (stateful): TCP state machine in a hash map, timeouts
6. SYN flood mitigation + per-IP rate limiting
7. Live web dashboard reading map stats
8. Attacker/server demo setup (hping3 floods)
9. Benchmarks vs iptables/nftables (final numbers on native Linux)
10. README, architecture diagram, demo video, report

## How to work with me (IMPORTANT)
- I'm learning eBPF through this project. I'm a strong programmer (competitive
  programming background) but new to kernel/networking code.
- Work in small steps: one milestone piece at a time, not giant code dumps.
- Before writing code, briefly explain the concept and WHY the design is the way it is.
- After writing code, explain the non-obvious lines, especially anything the
  verifier requires.
- When something fails, explain the error before fixing it.
- Occasionally leave a small piece for me to implement myself, with hints.
- Show me commands that need sudo and let me run them myself.
- Keep a setup script (setup_net.sh) that recreates the test network.
- Commit to git after each working step with a clear message.

## Documentation (maintain after EVERY milestone)

Keep docs in /docs. Update them as part of finishing each milestone;
a milestone is not done until its docs are written.

1. docs/milestones/NN-<name>.md: one file per milestone, containing:
   - Goal: what this milestone adds and why it's needed
   - Concepts: the theory needed to understand it (networking, eBPF, kernel),
     explained from scratch for someone new to kernel programming
   - Files changed: every file created/modified, with what changed and why
   - Code walkthrough: key code sections, explained line by line where non-obvious,
     especially verifier-related constraints
   - Design decisions: choices made, alternatives considered, and why rejected
   - Problems hit: errors encountered during development and how they were fixed
   - How to test it: exact commands and expected output
   - Viva/interview questions: 8-10 questions an examiner or interviewer could ask
     about this milestone, with model answers

2. docs/ARCHITECTURE.md: the current big picture: components, data flow
   (packet path from NIC to decision), maps and what they store. Keep it updated;
   include ASCII or Mermaid diagrams.

3. docs/GLOSSARY.md: every technical term introduced (XDP, verifier, map,
   BTF, CO-RE, conntrack, ...) with a short plain-English definition.

4. docs/DECISIONS.md: a running log: date, decision, reason.

5. README.md: project overview, setup, usage, results (kept user-facing).

Write docs for a reader who will study them later as course material:
clear, ordered from fundamentals upward, no unexplained jargon.
