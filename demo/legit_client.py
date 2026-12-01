#!/usr/bin/env python3
"""The "legitimate user" during a SYN flood: open a TCP connection to the
server every INTERVAL seconds and record whether it worked and how long the
handshake took.

Usage: legit_client.py HOST PORT DURATION INTERVAL TIMEOUT
Prints one line:  attempts=N ok=N failed=N median_ms=X p95_ms=X

A connect that succeeds in ~1000 ms or ~3000 ms means the first SYN (or
SYN-ACK) was lost and the kernel's SYN retransmit timer (1 s, then 2 s)
recovered it: the connection "worked", but a user would notice the delay.
"""
import socket
import sys
import time

host, port = sys.argv[1], int(sys.argv[2])
duration, interval, timeout = map(float, sys.argv[3:6])

times_ms, failed = [], 0
end = time.monotonic() + duration
while time.monotonic() < end:
    t0 = time.monotonic()
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        times_ms.append((time.monotonic() - t0) * 1000)
    except OSError:
        failed += 1
    rest = interval - (time.monotonic() - t0)
    if rest > 0:
        time.sleep(rest)


def pct(p):
    if not times_ms:
        return float("nan")
    s = sorted(times_ms)
    return s[min(len(s) - 1, int(p / 100 * len(s)))]


print(f"attempts={len(times_ms) + failed} ok={len(times_ms)} failed={failed} "
      f"median_ms={pct(50):.1f} p95_ms={pct(95):.1f}")
