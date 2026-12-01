#!/usr/bin/env python3
"""The "real user" for the attack demo (milestone 8): keeps connecting to the
server and prints one status line per second, e.g.

  [baseline]  OK      5/5 connects   median 0.3 ms
  [attack]    FAILING 0/1 connects   1 timed out

Usage: legit_live.py HOST PORT PHASE_FILE
PHASE_FILE holds the current phase name (written by attack_demo.sh); it is
re-read every second so the label follows the demo. Runs until killed.
"""
import socket
import sys
import time

host, port, phase_file = sys.argv[1], int(sys.argv[2]), sys.argv[3]
TIMEOUT_S = 1.0     # short, so a failing phase shows up within a second
INTERVAL_S = 0.2


def phase():
    try:
        with open(phase_file) as f:
            return f.read().strip() or "?"
    except OSError:
        return "?"


while True:
    ok, fail, times, errors = 0, 0, [], {}
    end = time.monotonic() + 1.0
    while time.monotonic() < end:
        t0 = time.monotonic()
        try:
            socket.create_connection((host, port), timeout=TIMEOUT_S).close()
            ok += 1
            times.append((time.monotonic() - t0) * 1000)
        except socket.timeout:
            fail += 1
            errors["timed out"] = errors.get("timed out", 0) + 1
        except OSError as e:          # e.g. refused: nothing listening
            fail += 1
            name = e.strerror.lower() if e.strerror else type(e).__name__
            errors[name] = errors.get(name, 0) + 1
        rest = INTERVAL_S - (time.monotonic() - t0)
        if rest > 0:
            time.sleep(rest)
    n = ok + fail
    if fail == 0:
        times.sort()
        detail = f"median {times[len(times) // 2]:.1f} ms"
        status = "OK"
    else:
        detail = ", ".join(f"{cnt} {what}" for what, cnt in errors.items())
        status = "FAILING" if ok == 0 else "DEGRADED"
    print(f"  [{phase():<12}] {status:<8} {ok}/{n} connects   {detail}", flush=True)
