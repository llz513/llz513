# -*- coding: utf-8 -*-
"""同步日报覆盖结论与已推送内容（参考 push-verify.json 修正版口径），只更新 daily-brief/2026-11-23.md"""
import io, sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

p = str(ROOT / 'skills' / 'daily-vuln-brief' / 'daily-brief' / '2026-11-23.md')
s = open(p, encoding="utf-8").read()

s = s.replace(
    "| 3 | CVE-2026-129448 | Apache Roller XML-RPC 反序列化 RCE | KEV 新增（11-20）+ 在野利用 + 预警群点名；EPSS 0.0546 / pct 0.93 | 未覆盖（三表核查）。【建议增补】HTTP XML-RPC 明文反序列化，可提取流量特征 | 走应急 → emergency-vuln-response 评估 DPI 规则 |",
    "| 3 | CVE-2026-129448 | Apache Roller XML-RPC 反序列化 RCE | KEV 新增（11-20）+ 在野利用 + 预警群点名；EPSS 0.0546 / pct 0.93 | **本地已有 DPI 规则 `4000865`**（11-21 应急增补，台账未登记；三表核查台账未命中）→ 今日动作：补登台账 + 跟踪命中 | 补登台账；命中跟进 |")

s = s.replace(
    "| 4 | CVE-2025-42884 | SAP NetWeaver Enterprise Portal 注入 | KEV 新增（11-20）+ 在野利用 + 预警群点名；EPSS 0.0071 / pct 0.55 | 未覆盖（三表核查）。【建议增补】HTTP 请求路径/特殊元素注入，明文可检 | 走应急 → 评估 DPI 规则 |",
    "| 4 | CVE-2025-42884 | SAP NetWeaver Enterprise Portal 注入 | KEV 新增（11-20）+ 在野利用 + 预警群点名；EPSS 0.0071 / pct 0.55 | 未覆盖（三表核查）。【DPI 不可写·扫描可增补】配置/门户强依赖 | 应急：扫描增补 |")

s = s.replace(
    "- CVE-2026-115560（PHP Session 反序列化，11-19 披露）：**已覆盖**——dpi-趋势规则 `1012754`（`26-065.dsru`，发版 2026.10.23，与 CVE-2026-109618/109619 同族），无需重复处置。",
    "- CVE-2026-115560（PHP Session 反序列化，11-19 披露）：**已覆盖**——dpi-趋势规则 `1012754`（`26-065.dsru`，发版 2026.10.23，与 CVE-2026-109618/109619 同族），无需重复处置。\n- 缺口窗口观察：FortiWeb CVE-2025-58034（EPSS 0.547 在野）台账未覆盖，流量特征可观察，暂不升主线。\n- 4 条 KEV 新增（129448/123890/42884/76466）CISA due date 均为 2026-11-23（今日），处置时限已到。")

s = s.replace(
    "- ② CVE-2026-129448、CVE-2025-42884 为明文 HTTP 可检特征，建议纳入 DPI 规则增补评估；",
    "- ② CVE-2026-129448 本地已有 DPI 规则 4000865（台账未登记），今日补登台账并跟踪命中；其余未覆盖 KEV 走扫描增补/暴露面排查；")

s = s.replace(
    "# 今日关注漏洞 · 2026-11-23\n",
    "# 今日关注漏洞 · 2026-11-23\n\n> 14:09 校对修订：与已推送飞书修正版（14:02，msg om_x100b7f093edba4b4b095fce17682d54）口径对齐——CVE-2026-129448 本地已有 DPI 规则 4000865（台账未登记）；SAP CVE-2025-42884 改为【DPI 不可写·扫描可增补】；附新增缺口窗口与 due date 提醒。\n")

open(p, "w", encoding="utf-8").write(s)
print("report synced")
