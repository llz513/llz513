#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P0 + 未覆盖 + 可增补 → 自动起应急任务（幂等）。"""
from __future__ import annotations

import glob
import json
import os
import sys
import urllib.parse
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JUDGED = os.path.join(ROOT, "state", "judged.json")
VERDICTS = os.path.join(ROOT, "state", "verdicts")
EMERGENCY_ROOT = r"E:\AI-应急响应\任务\应急漏洞响应开发"
KB_ROOT = r"E:\AI-应急响应\知识留存"


def _pick_port():
    """server.mjs 默认 18081。

    2026-12-15 修：不再回退 18080。18080 曾被一个 cwd=E:\\AI 的旧实例占用，
    那个实例的数据根是 E:\\AI\\任务，与主实例 E:\\AI-应急响应\\任务 不是同一个，
    回退过去会把任务建到错误的地方（当天就误建了 136858 的 ffh9）。
    18081 不通就让它失败，报错比建错地方好。
    """
    import socket
    s = socket.socket()
    s.settimeout(0.6)
    try:
        if s.connect_ex(("127.0.0.1", 18081)) == 0:
            return 18081
    finally:
        s.close()
    return 18081


def existing(cve):
    # 只要该 CVE 已有应急任务（任何状态：done/running/failed/paused），就不再重复开发。
    # 用户 2026-11-30 定：已经做过应急的漏洞不重复开发。
    #
    # 2026-12-15 修：原来只 glob `任务/应急漏洞响应开发/<cve>*/status.json`，
    # 两类真实存在的任务查不到 → 反复重复建单：
    #   ① 卡在早期步骤、status.json 还没落盘的空壳目录（如 136858 的 9ezf）
    #   ② 已归档进 知识留存\ 的任务（如 136858 的 g0n9，目录名带前缀）
    # 改成：目录存在即算「做过」，并且两个位置都查。
    pats = [
        os.path.join(EMERGENCY_ROOT, cve + "*"),
        os.path.join(KB_ROOT, "*" + cve + "*"),
    ]
    for pat in pats:
        for d in glob.glob(pat):
            if not os.path.isdir(d):
                continue
            st = os.path.join(d, "status.json")
            if os.path.exists(st):
                try:
                    j = json.load(open(st, encoding="utf-8-sig"))
                    return j.get("id") or os.path.basename(d)
                except Exception:
                    pass
            # 没有 status.json 的空壳也算（卡住的也算做过，不能重跑）
            return os.path.basename(d)
    return None


def main():
    os.makedirs(VERDICTS, exist_ok=True)
    j = json.load(open(JUDGED, encoding="utf-8-sig"))
    out = []
    for x in j.get("items") or []:
        cve = x.get("cve_id")
        if not cve or x.get("priority") != "P0" or x.get("covered"):
            continue
        if not (x.get("vp_addable") or x.get("scan_addable")):
            continue
        # 用户已判定不起应急（如 2026-12-10 的 CVE-2026-52910）→ 永久跳过
        vp_exist = os.path.join(VERDICTS, cve + ".json")
        if x.get("emergency_skip"):
            out.append({"cve": cve, "status": "skip_by_user",
                        "reason": "用户已判定不起应急"})
            continue
        hit = existing(cve)
        if hit:
            out.append({"cve": cve, "status": "exists", "task": hit})
            continue
        vp = os.path.join(VERDICTS, cve + ".json")
        verdict = {
            "cve_id": cve,
            "vuln_name": x.get("name") or x.get("vuln_name") or cve,
            "vendor_product": x.get("vendor_product") or "",
            "priority": x.get("priority"),
            "severity": "CRITICAL" if x.get("full_score") else x.get("severity", "CRITICAL"),
            "vp_addable": bool(x.get("vp_addable")),
            "scan_addable": bool(x.get("scan_addable")),
            "has_poc": bool(x.get("has_poc")),
            "in_wild": bool(x.get("in_kev")),
            "epss": x.get("epss"),
            "vp_reason": x.get("vp_reason") or "",
            "scan_reason": x.get("scan_reason") or "",
            "priority_reason": x.get("notes") or "",
            "reason_codes": x.get("reason_codes") or [],
            "coverage_source": x.get("coverage_source") or "",
            "judge_by": "AI",
        }
        json.dump(verdict, open(vp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        qs = urllib.parse.urlencode({
            "module": "emergency", "chain": "B", "id": cve, "autoDecide": "1",
            "preArtifacts": json.dumps([{"name": "上游研判verdict", "path": vp, "type": "json"}], ensure_ascii=False),
        })
        port = _pick_port()
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/start2?" % port + qs, timeout=20) as r:
                d = json.loads(r.read().decode("utf-8", "replace"))
            out.append({"cve": cve, "status": "created", "port": port, "task": d.get("id")})
        except Exception as e:
            out.append({"cve": cve, "status": "error", "port": port, "error": str(e)[:160]})
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
