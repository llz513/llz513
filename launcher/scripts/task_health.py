#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""任务体检：从 70 个任务的 status.json 聚合失败/卡死热点，反哺规则建设。"""
import io
import json
import os
import re
import sys
from collections import Counter
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


sys.stdout.reconfigure(encoding="utf-8", errors="replace")
JOBS = str(ROOT / '任务')

tasks = []
for mod in os.listdir(JOBS):
    mp = os.path.join(JOBS, mod)
    if not os.path.isdir(mp):
        continue
    sf = os.path.join(mp, "status.json")
    if os.path.exists(sf):
        try:
            tasks.append(json.load(io.open(sf, encoding="utf-8-sig")))
            continue
        except Exception:
            pass
    for d in os.listdir(mp):
        sf2 = os.path.join(mp, d, "status.json")
        if os.path.isdir(os.path.join(mp, d)) and os.path.exists(sf2):
            try:
                tasks.append(json.load(io.open(sf2, encoding="utf-8-sig")))
            except Exception:
                pass

status_by_module = {}
step_fail = Counter()
step_total = Counter()
step_auto = Counter()   # 自动登记（worker 没自己写 result.json）
step_notes = Counter()
fail_tasks = []

for t in tasks:
    mod = t.get("moduleName") or t.get("module") or "?"
    status_by_module.setdefault(mod, Counter())[t.get("status", "?")] += 1
    if t.get("status") == "failed":
        fail_tasks.append(t.get("title") or t.get("id"))
    for s in t.get("steps") or []:
        k = s.get("key") or "?"
        step_total[k] += 1
        if s.get("status") == "failed":
            step_fail[k] += 1
            note = str(s.get("note") or "")[:60]
            if note:
                step_notes[note.split("：")[0][:20]] += 1
        if re.search(r"自动登记|卡死", str(s.get("note") or "")):
            step_auto[k] += 1

print("=== 任务状态总览 ===")
for mod, c in sorted(status_by_module.items()):
    total = sum(c.values())
    print(f"  {mod}: 共{total} | " + " ".join(f"{k}={v}" for k, v in c.most_common()))

print("\n=== 步骤失败率 Top10（失败/总次数）===")
for k, f in step_fail.most_common(10):
    print(f"  {k}: {f}/{step_total[k]} 失败")

print("\n=== 自动登记/卡死 Top10（worker 没正常交卷的次数）===")
for k, n in step_auto.most_common(10):
    print(f"  {k}: {n}/{step_total[k]}")

print("\n=== 失败任务清单 ===")
for t in fail_tasks:
    print(" -", t)
