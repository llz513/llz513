#!/usr/bin/env python3
"""tcpdecode.py — 解析容器 /proc/net/tcp，统计端口与状态（经 docker exec 喂入 stdin）"""
import sys
from collections import Counter

STATES = {"01": "ESTAB", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
          "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
          "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}
c = Counter()
rows = []
for line in sys.stdin:
    p = line.split()
    if len(p) < 4 or p[0] == "sl":
        continue
    lp = int(p[1].split(":")[1], 16)
    rp = int(p[2].split(":")[1], 16)
    st = STATES.get(p[3], p[3])
    c[(lp, rp, st)] += 1
    rows.append((lp, rp, st, p[1], p[2]))
for (lp, rp, st), n in sorted(c.items()):
    print(f"{n:3d}  local:{lp:<6} remote:{rp:<6} {st}")
