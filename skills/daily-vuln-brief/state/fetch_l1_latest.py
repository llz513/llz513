# -*- coding: utf-8 -*-
"""拉取飞书预警群最近消息，判断 14:02 推送后是否有新情报"""
import json, subprocess, sys, io, shutil, datetime
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

CHAT = "oc_650e5412e4cda33d972cc8241a3f6b8b"
exe = shutil.which("lark-cli.cmd") or shutil.which("lark-cli")
params = json.dumps({
    "container_id_type": "chat",
    "container_id": CHAT,
    "sort_type": "ByCreateTimeDesc",
    "page_size": "50",
})
r = subprocess.run([exe, "api", "GET", "/open-apis/im/v1/messages",
                    "--params", params, "--format", "json"],
                   capture_output=True, text=True, encoding="utf-8")
if r.returncode != 0:
    print("FAIL rc", r.returncode, r.stderr[:500]); sys.exit(1)
resp = json.loads(r.stdout)
if not resp.get("ok"):
    print("FAIL", json.dumps(resp, ensure_ascii=False)[:500]); sys.exit(1)
data = resp["data"]["items"]
data.sort(key=lambda m: int(m.get("create_time", 0)))
fmt = lambda ms: datetime.datetime.fromtimestamp(int(ms)/1000).strftime("%m-%d %H:%M")
print("count:", len(data), "| oldest:", fmt(data[0]["create_time"]), "| newest:", fmt(data[-1]["create_time"]))
for m in data[-10:]:
    c = m["body"]["content"]
    try:
        inner = json.loads(c)
        txt = inner.get("text") or inner.get("title") or ""
    except Exception:
        txt = c
    print(f"{fmt(m['create_time'])} | {m['message_id'][:24]}... | {txt.replace(chr(10),' ')[:70]}")
json.dump(data, open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-latest-now.json'), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
