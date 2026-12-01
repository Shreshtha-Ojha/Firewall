#!/usr/bin/env python3
"""Minimal TCP listener for the SYN-flood demo: accept, close, repeat.

Usage: tcp_server.py ADDR PORT BACKLOG

BACKLOG matters: Linux caps the SYN queue (half-open connections) of a
listening socket at its listen() backlog (itself capped by
net.core.somaxconn). The flood's job is to fill that queue.
"""
import socket
import sys

addr, port, backlog = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((addr, port))
s.listen(backlog)
while True:
    c, _ = s.accept()
    c.close()
