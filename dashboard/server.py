#!/usr/bin/env python3
"""Dashboard server (milestone 7, step 2).

Polls `fw stats --json` once per interval and serves the latest snapshot:

  GET /             the dashboard page (dashboard/index.html)
  GET /api/stats    latest snapshot, one JSON object
  GET /events       Server-Sent Events: one "data: <snapshot>" per poll

A snapshot is `fw stats --json` + `fw list --json` + `fw ct --json` and a
sequence number:
  {"seq": 17, "mono_ns": N, "stats": {...},
   "config": {"settings": [...], "src_rules": [...], "port_rules": [...]},
   "conntrack": {"total": N, "by_state": {...}, "top_sources": [...], ...}}
If `fw list` or `fw ct` fails, its key is replaced by "config_error" /
"conntrack_error"; the counters are still delivered. When
`fw stats` fails (e.g. firewall not loaded):
  {"seq": 17, "mono_ns": N, "error": "first line of fw's stderr"}

Runs as root (fw needs it), so it listens on 127.0.0.1 only, accepts no
input besides the path, and runs fw without a shell.

Usage: sudo dashboard/server.py [--port 8080] [--interval 1.0]
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
FW = os.path.join(os.path.dirname(HERE), "fw")
PAGE = os.path.join(HERE, "index.html")
KEEPALIVE_S = 15      # SSE comment line when nothing new: detects dead clients


class Poller:
    """Runs fw every `interval` seconds; keeps the latest snapshot.

    Readers wait on `cond` for `seq` to change, so every connected browser
    is woken once per poll, and fw runs once per poll however many browsers
    are connected.
    """

    def __init__(self, interval):
        self.interval = interval
        self.cond = threading.Condition()
        self.seq = 0
        self.snapshot = None   # JSON text of the latest snapshot

    @staticmethod
    def run_fw(*args):
        """Run `fw ARGS --json`. Returns (parsed JSON, None) or (None, error text)."""
        try:
            r = subprocess.run([FW, *args, "--json"], capture_output=True,
                               text=True, timeout=5)
            if r.returncode == 0:
                return json.loads(r.stdout), None
            lines = r.stderr.strip().splitlines()
            return None, lines[0] if lines else f"fw exited {r.returncode}"
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
            return None, f"{type(e).__name__}: {e}"

    def poll_once(self):
        snap, err = self.run_fw("stats")
        if err:
            snap = {"error": err}
        else:
            for key, cmd in (("config", "list"), ("conntrack", "ct")):
                data, err = self.run_fw(cmd)
                if err:
                    snap[key + "_error"] = err
                else:
                    snap[key] = data
        # Same clock as fw's mono_ns (CLOCK_MONOTONIC), for error snapshots.
        snap.setdefault("mono_ns", time.monotonic_ns())
        with self.cond:
            self.seq += 1
            snap["seq"] = self.seq
            self.snapshot = json.dumps(snap)
            self.cond.notify_all()

    def run(self):
        while True:
            t0 = time.monotonic()
            self.poll_once()
            time.sleep(max(0.0, self.interval - (time.monotonic() - t0)))

    def wait_newer(self, seen, timeout):
        """Block until a snapshot newer than `seen` exists (or timeout).
        Returns (seq, snapshot); seq == seen means timeout."""
        with self.cond:
            self.cond.wait_for(lambda: self.seq != seen, timeout)
            return self.seq, self.snapshot


class Handler(BaseHTTPRequestHandler):
    poller = None  # set in main()

    def log_message(self, fmt, *args):  # no per-request logging
        pass

    def send_body(self, code, ctype, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/stats":
            _, snap = self.poller.wait_newer(0, 6)   # waits only before the 1st poll
            if snap is None:                         # fw hung on the very first poll
                snap = json.dumps({"error": "no data yet", "mono_ns": time.monotonic_ns()})
            self.send_body(200, "application/json", snap)
        elif path == "/events":
            self.stream_events()
        elif path in ("/", "/index.html"):
            try:
                with open(PAGE, encoding="utf-8") as f:
                    page = f.read()
            except OSError:
                self.send_body(500, "text/plain", "dashboard/index.html missing\n")
                return
            self.send_body(200, "text/html; charset=utf-8", page)
        else:
            self.send_body(404, "text/plain", "not found\n")

    def stream_events(self):
        # SSE: a never-ending response; each message is "data: ...\n\n".
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        seen = 0
        try:
            while True:
                seq, snap = self.poller.wait_newer(seen, KEEPALIVE_S)
                if seq == seen:
                    self.wfile.write(b": keepalive\n\n")   # comment line
                else:
                    seen = seq
                    self.wfile.write(f"data: {snap}\n\n".encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass   # browser tab closed: just end this thread


def main():
    ap = argparse.ArgumentParser(description="XDP firewall dashboard server")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--interval", type=float, default=1.0,
                    help="seconds between fw polls (default 1.0)")
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit(f"run as root (fw reads BPF maps): sudo {sys.argv[0]}")
    if not os.access(FW, os.X_OK):
        sys.exit(f"{FW} not found; run 'make' first")
    if not 0.1 <= a.interval <= 60:
        sys.exit("--interval must be between 0.1 and 60")

    poller = Poller(a.interval)
    threading.Thread(target=poller.run, daemon=True).start()
    Handler.poller = poller
    ThreadingHTTPServer.daemon_threads = True    # SSE threads die with us
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    print(f"dashboard: http://localhost:{a.port}/  (polling {FW} every {a.interval} s; "
          "Ctrl-C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
