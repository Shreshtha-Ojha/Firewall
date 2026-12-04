#!/usr/bin/env python3
"""Summarise bench/compare.sh results: one table per scenario (median over
the repetitions), then the difference each mode makes compared with "none".

Usage: bench/report.py RESULTS.jsonl [--markdown]
"""
import json
import statistics
import sys
from collections import defaultdict

SCEN_TITLE = {
    "clean": "No attack (cost of the firewall itself)",
    "udp-flood": "UDP flood from a blocklisted source",
    "udp-drop": "UDP flood from a blocklisted source, no download (CPU per packet)",
    "udp-drop-1k": "Same, with 1000 blocklist entries",
    "syn-flood": "SYN flood, 1 spoofed source, SYN cookies OFF",
    "syn-cookies": "SYN flood, 1 spoofed source, SYN cookies ON (Linux default)",
    "syn-flood-8": "SYN flood, 8 spoofed sources, SYN cookies ON",
}


def med(rows, key):
    vals = [r[key] for r in rows if r.get(key) is not None]
    return statistics.median(vals) if vals else None


def summarise(rows):
    secs = med(rows, "secs")
    ok = sum(r["legit_ok"] for r in rows)
    att = sum(r["legit_attempts"] for r in rows)
    bps = med(rows, "iperf_bps")
    # Softirq time per attack packet only means something when the attack is
    # (almost) the only traffic, i.e. in scenarios without the download.
    # Computed per run, then the median: a ratio of medians can mix two runs.
    per_run = [r["softirq_pct"] / 100 * r["secs"] * 1e9 / r["attack_sent"]
               for r in rows if r["attack_sent"]]
    ns = statistics.median(per_run) if per_run and bps is None else None
    return {
        "n": len(rows),
        "ns_pkt": ns,
        "attack_kpps": med(rows, "attack_sent") / secs / 1e3,
        "ip_in_kpps": med(rows, "ip_in") / secs / 1e3,
        "ip_out_kpps": med(rows, "ip_out") / secs / 1e3,
        "fw_drop_kpps": med(rows, "fw_dropped") / secs / 1e3,
        "softirq": med(rows, "softirq_pct"),
        "busy": med(rows, "busy_pct"),
        "ok_pct": 100 * ok / att if att else 0.0,
        "ok": ok, "att": att,
        "med_ms": med(rows, "legit_median_ms"),
        "p95_ms": med(rows, "legit_p95_ms"),
        "gbps": None if bps is None else bps / 1e9,
        "synrecv": med(rows, "synrecv_peak"),
    }


def ms(v):
    return "-" if v is None else f"{v:.1f}"


COLS = [  # header, width, formatter
    ("mode", 8, lambda s: s["mode"]),
    ("attack kpps", 11, lambda s: f"{s['attack_kpps']:.0f}"),
    ("to IP stack kpps", 16, lambda s: f"{s['ip_in_kpps']:.1f}"),
    ("sent out kpps", 13, lambda s: f"{s['ip_out_kpps']:.1f}"),
    ("fw drops kpps", 13, lambda s: f"{s['fw_drop_kpps']:.0f}"),
    ("softirq CPU", 11, lambda s: f"{s['softirq']:.0f}%"),
    ("ns/packet", 9, lambda s: "-" if s["ns_pkt"] is None else f"{s['ns_pkt']:.0f}"),
    ("user connects", 13, lambda s: f"{s['ok_pct']:.0f}% ({s['ok']}/{s['att']})"),
    ("median ms", 9, lambda s: ms(s["med_ms"])),
    ("p95 ms", 7, lambda s: ms(s["p95_ms"])),
    ("download Gbit/s", 15, lambda s: "-" if s["gbps"] is None else f"{s['gbps']:.2f}"),
    ("half-open", 9, lambda s: f"{s['synrecv']:.0f}"),
]


def table(stats, markdown):
    if markdown:
        out = ["| " + " | ".join(h for h, _, _ in COLS) + " |",
               "|" + "|".join("---" for _ in COLS) + "|"]
        out += ["| " + " | ".join(f(s) for _, _, f in COLS) + " |" for s in stats]
    else:
        out = ["  " + "  ".join(f"{h:>{w}}" for h, w, _ in COLS)]
        out += ["  " + "  ".join(f"{f(s):>{w}}" for _, w, f in COLS) for s in stats]
    return "\n".join(out)


def ratio(a, b):
    """How many times smaller b is than a, as text."""
    if a <= 0:
        return "n/a"
    if b <= a / 1000:
        return f"{a:.0f} -> ~0"
    return f"{a / b:.1f}x less" if b < a else f"{b / a:.1f}x more"


def benefits(scen, base, s):
    """Plain-English differences of mode s against the no-firewall run."""
    lines = []
    if scen == "clean":
        d = (s["gbps"] - base["gbps"]) / base["gbps"] * 100 if base["gbps"] else 0
        lines.append(f"download {base['gbps']:.2f} -> {s['gbps']:.2f} Gbit/s ({d:+.0f}%)")
        if base["med_ms"] is not None and s["med_ms"] is not None:
            lines.append(f"connect time {base['med_ms']:.1f} -> {s['med_ms']:.1f} ms (median)")
        return lines
    lines.append(f"user connects {base['ok_pct']:.0f}% -> {s['ok_pct']:.0f}%")
    if base["med_ms"] is not None and s["med_ms"] is not None:
        lines.append(f"connect time {base['med_ms']:.1f} -> {s['med_ms']:.1f} ms (median), "
                     f"{ms(base['p95_ms'])} -> {ms(s['p95_ms'])} ms (p95)")
    lines.append(f"packets reaching the IP stack: {ratio(base['ip_in_kpps'], s['ip_in_kpps'])}"
                 f" ({base['ip_in_kpps']:.0f} -> {s['ip_in_kpps']:.0f} kpps)")
    lines.append(f"packets the host sent out (replies, SYN-ACKs): "
                 f"{base['ip_out_kpps']:.0f} -> {s['ip_out_kpps']:.0f} kpps")
    lines.append(f"softirq CPU {base['softirq']:.0f}% -> {s['softirq']:.0f}% "
                 f"while absorbing {base['attack_kpps']:.0f} -> {s['attack_kpps']:.0f} kpps of attack")
    if base["ns_pkt"] and s["ns_pkt"]:
        lines.append(f"softirq CPU per attack packet: {base['ns_pkt']:.0f} -> {s['ns_pkt']:.0f} ns")
    if base["gbps"] is not None and s["gbps"] is not None:
        lines.append(f"download during the attack {base['gbps']:.2f} -> {s['gbps']:.2f} Gbit/s")
    return lines


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: report.py RESULTS.jsonl [--markdown]")
    md = "--markdown" in sys.argv[2:]
    groups = defaultdict(list)
    order_s, order_m = [], []
    with open(sys.argv[1]) as f:
        for line in f:
            r = json.loads(line)
            groups[(r["scenario"], r["mode"])].append(r)
            if r["scenario"] not in order_s:
                order_s.append(r["scenario"])
            if r["mode"] not in order_m:
                order_m.append(r["mode"])
    for scen in order_s:
        stats = []
        for m in order_m:
            if (scen, m) in groups:
                s = summarise(groups[(scen, m)])
                s["mode"] = m
                stats.append(s)
        reps = max(s["n"] for s in stats)
        head = f"{SCEN_TITLE.get(scen, scen)}  [{scen}, median of {reps} runs]"
        print(f"### {head}\n" if md else head)
        print(table(stats, md))
        base = next((s for s in stats if s["mode"] == "none"), None)
        for s in stats:
            if base is None or s is base:
                continue
            print(f"\n{s['mode']} vs none:" if md else f"  {s['mode']} vs none:")
            for line in benefits(scen, base, s):
                print(f"- {line}" if md else f"    - {line}")
        print()
    if not md:
        print("columns: attack kpps = attack packets sent per second; to IP stack = packets that\n"
              "reached the kernel's IP layer (all traffic, incl. the user's); sent out = packets\n"
              "the host sent; fw drops = dropped by that mode's firewall; softirq CPU = packet\n"
              "processing, % of one CPU; ns/packet = softirq CPU time per attack packet; user connects = the user's TCP connects that succeeded\n"
              "(3 s timeout); download = the user's iperf3 throughput from the same host;\n"
              "half-open = peak SYN_RECV connections on the attacked listener.")


if __name__ == "__main__":
    main()
