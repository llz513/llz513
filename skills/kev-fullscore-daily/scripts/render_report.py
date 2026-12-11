#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 state/judged.json 渲染成标准研判报告表格（单表一行一个 CVE）。"""
from __future__ import annotations

import json
import os
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def s(v, n=160):
    if v is None:
        return "无"
    if isinstance(v, list):
        v = ", ".join(str(x) for x in v)
    return str(v).replace("\n", " ").replace("|", "/")[:n]


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "state", "judged.json")
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "state", "研判报告.md")
    j = json.load(open(src, encoding="utf-8-sig"))
    items = j.get("items") or []
    counts = {}
    for x in items:
        counts[x.get("priority", "?")] = counts.get(x.get("priority", "?"), 0) + 1
    vp = sum(1 for x in items if x.get("vp_addable"))
    scan = sum(1 for x in items if x.get("scan_addable"))
    covered = sum(1 for x in items if x.get("covered"))

    lines = []
    lines.append("# 漏洞规则增补研判报告")
    lines.append("")
    lines.append("> 研判对象：%d 个 CVE（KEV / CVSS 10.0 日更批量）" % len(items))
    lines.append("> 研判模式：批量研判（复用 watch 已研判结果）")
    lines.append("> 判定人：AI ｜ 是否发布：留空（发布为人工闸门）")
    lines.append("")
    lines.append("## 一、漏洞研判汇总表")
    lines.append("")
    lines.append("| 漏洞编号 | 影响软件 | 攻击向量 | EPSS | POC链接 | 虚拟补丁是否可增补 | 虚拟补丁增补说明 | 漏洞原理简析 | DPI参考特征 | 漏洞扫描是否可增补 | 漏洞扫描增补原因 | Threat | Ruleability | 优先级 | Recommended Engine | Reason Codes | Confidence |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- | :---: | :--- | ---: | ---: | :---: | :--- | :--- | :---: |")
    for x in sorted(items, key=lambda y: ({"P0": 0, "P1": 1, "P2": 2, "P3": 3}.get(y.get("priority"), 9), -(y.get("priority_score") or 0))):
        eng = []
        if x.get("vp_addable"):
            eng.append("DPI")
        if x.get("scan_addable"):
            eng.append("漏洞扫描")
        eng = " + ".join(eng) if eng else "无"
        epss = x.get("epss")
        epss_s = ("%.5f" % float(epss)) if isinstance(epss, (int, float)) else s(epss, 30)
        if x.get("epss_percentile") is not None:
            epss_s += " (%s)" % x.get("epss_percentile")
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | **%s** | %s | %s | %s |" % (
            s(x.get("cve_id"), 40), s(x.get("vendor_product"), 80), s(x.get("attack_vector") or x.get("vector"), 40),
            epss_s, s(x.get("poc_refs"), 90),
            "是" if x.get("vp_addable") else "否", s(x.get("vp_reason"), 220),
            s((x.get("name") or "") + ("；" + str(x.get("vuln_type")) if x.get("vuln_type") else ""), 160),
            s(x.get("notes") or x.get("vp_reason"), 160),
            "是" if x.get("scan_addable") else "否", s(x.get("scan_reason"), 220),
            x.get("threat_score", "-"), x.get("ruleability_dpi", "-"), x.get("priority", "-"), eng,
            s(x.get("reason_codes"), 120), x.get("confidence") or "A",
        ))
    lines.append("")
    lines.append("## 二、结论汇总")
    lines.append("")
    lines.append("- 本轮研判：**%d** 个 CVE" % len(items))
    lines.append("- 已覆盖：**%d** 个" % covered)
    lines.append("- DPI 可增补：**%d** 个；漏洞扫描可增补：**%d** 个" % (vp, scan))
    lines.append("- 优先级：P0 **%d** / P1 **%d** / P2 **%d** / P3 **%d**" % (
        counts.get("P0", 0), counts.get("P1", 0), counts.get("P2", 0), counts.get("P3", 0)))
    lines.append("")
    lines.append("## 三、P0/P1 清单")
    lines.append("")
    for x in items:
        if x.get("priority") in ("P0", "P1"):
            lines.append("- **%s** %s（%s）｜%s｜%s" % (
                x.get("priority"), x.get("cve_id"), x.get("vendor_product"),
                "已覆盖" if x.get("covered") else "未覆盖",
                "DPI可增补" if x.get("vp_addable") else ("扫描可增补" if x.get("scan_addable") else "不可增补")))
    lines.append("")

    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    open(out, "w", encoding="utf-8", newline="").write("\n".join(lines))
    print("wrote", out, "rows", len(items))


if __name__ == "__main__":
    main()
