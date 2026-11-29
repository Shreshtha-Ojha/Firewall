#!/usr/bin/env python3
"""Send ONE hand-made Ethernet frame out of an interface (used by tests/run.sh).

hping3 builds well-formed packets; the firewall's malformed / fragment paths
need frames a normal stack never sends, so we build the bytes ourselves and
write them to an AF_PACKET raw socket (below IP: the kernel adds nothing).

usage (as root, normally inside the netns):
    craft.py <iface> <kind> <dst_mac>
kinds:
    short_tcp  IPv4, protocol TCP, but only 8 bytes after the IP header
               (a TCP header needs 20)           -> expect stats.malformed +1
    bad_ihl    IPv4 with IHL = 4 (16-byte header; the minimum is 5 = 20 B)
                                                 -> expect stats.malformed +1
    fragment   IPv4 TCP non-first fragment (offset 800 B) with 8 payload
               bytes: too short for TCP, but a later fragment has no TCP
               header anyway, so it must NOT count as malformed
                                                 -> expect stats.fragment +1
"""
import socket
import struct
import sys

SRC_IP = "10.0.0.2"
DST_IP = "10.0.0.1"


def checksum(data: bytes) -> int:
    """RFC 1071 Internet checksum (one's-complement sum of 16-bit words)."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(proto: int, payload: bytes, ihl: int = 5, frag_off: int = 0) -> bytes:
    """A 20-byte IPv4 header (IHL field may lie, see bad_ihl) + payload."""
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl,         # version 4, header length in 32-bit words
        0,                      # TOS
        20 + len(payload),      # total length
        0x1234,                 # identification
        frag_off,               # flags (3 bits) + fragment offset (13 bits, units of 8 B)
        64,                     # TTL
        proto,
        0,                      # checksum placeholder
        socket.inet_aton(SRC_IP),
        socket.inet_aton(DST_IP),
    )
    csum = checksum(hdr)
    return hdr[:10] + struct.pack("!H", csum) + hdr[12:] + payload


KINDS = {
    "short_tcp": lambda: ipv4(socket.IPPROTO_TCP, b"\0" * 8),
    "bad_ihl":   lambda: ipv4(socket.IPPROTO_TCP, b"\0" * 20, ihl=4),
    "fragment":  lambda: ipv4(socket.IPPROTO_TCP, b"\0" * 8, frag_off=100),
}


def mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


def main() -> int:
    if len(sys.argv) != 4 or sys.argv[2] not in KINDS:
        print(__doc__, file=sys.stderr)
        return 2
    iface, kind, dst_mac = sys.argv[1:]
    with open(f"/sys/class/net/{iface}/address") as f:
        src_mac = f.read().strip()
    eth = mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", 0x0800)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
        s.bind((iface, 0))
        s.send(eth + KINDS[kind]())
    return 0


if __name__ == "__main__":
    sys.exit(main())
