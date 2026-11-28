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
