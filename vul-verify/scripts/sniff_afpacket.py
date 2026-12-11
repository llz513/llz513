#!/usr/bin/env python3
"""Zero-dependency AF_PACKET pcap sniffer (guest-side, run as root).
Usage: python3 sniff8123.py <out.pcap> [iface] [port]
Captures all TCP frames on <port> and writes classic libpcap (EN10MB)."""
import socket, struct, sys, time

out = sys.argv[1]
iface = sys.argv[2] if len(sys.argv) > 2 else 'enp0s3'
port = int(sys.argv[3]) if len(sys.argv) > 3 else 8123

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind((iface, 0))
f = open(out, 'wb')
f.write(struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
f.flush()
print(f'sniffing {iface} tcp/{port} -> {out}', flush=True)

while True:
    pkt = s.recv(65535)
    if len(pkt) < 54 or pkt[12:14] != b'\x08\x00':
        continue
    ihl = (pkt[14] & 0x0F) * 4
    if len(pkt) < 14 + ihl + 4 or pkt[14 + 9] != 6:
        continue
    sp, dp = struct.unpack('>HH', pkt[14 + ihl:14 + ihl + 4])
    if port != sp and port != dp:
        continue
    ts = time.time()
    sec = int(ts)
    usec = int((ts - sec) * 1_000_000)
    f.write(struct.pack('<IIII', sec, usec, len(pkt), len(pkt)))
    f.write(pkt)
    f.flush()
