# -*- coding: utf-8 -*-
"""同步快照 seen_ids：并入本轮新增（参考 update_snapshot.py 的 new_ids 清单）"""
import json, io, sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
p = str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'last-brief.json')
snap = json.load(open(p, encoding="utf-8"))
seen = snap.get("seen_ids", {})
new_ids = ["CVE-2026-109618","CVE-2026-109619","CVE-2025-58034","CVE-2025-12916","CVE-2025-31133","CVE-2025-52565"]
added = [k for k in new_ids if k not in seen]
for k in new_ids:
    seen[k] = seen.get(k, 0) + 1
snap["seen_ids"] = seen
snap["updated"] = "2026-11-23T14:10:00+08:00"
json.dump(snap, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("snapshot synced, added:", added, "total seen:", len(seen))
