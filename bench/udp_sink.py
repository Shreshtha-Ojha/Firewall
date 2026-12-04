#!/usr/bin/env python3
"""A UDP service for the flood benchmark: receive datagrams and throw them
away, like a DNS or game server would after looking at them.

It exists so that a UDP flood without a firewall costs what it costs in real
life: every packet goes through the IP and UDP layers and into this socket
(or is dropped there when the socket buffer is full). The benchmark counts
those packets with nstat; this program counts nothing itself.

Usage: udp_sink.py ADDR PORT
"""
import socket
import sys

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    s.recv(2048)
