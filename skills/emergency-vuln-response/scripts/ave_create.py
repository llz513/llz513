#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AVE 编号申请（新建漏洞记录）——默认 dry-run，必须人工确认后才提交。

背景（2026-12-01 用户指出）：此前 E0 后直接调 API 创建 AVE，没给用户确认字段清单。
现在强制两段式：
  1) python ave_create.py --payload <json>            # 只打印字段清单（dry-run）
  2) python ave_create.py --payload <json> --confirm  # 用户确认后才真正 POST

API Key 只从环境变量 AVE_API_KEY 读取，禁止写进任何文件。
接口：POST https://sdk.tip.asiainfo-sec.com/vuln/v1/vuln_create（见飞书《新建漏洞记录API（无规则）》）
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

API = "https://sdk.tip.asiainfo-sec.com/vuln/v1/vuln_create"
RISKS = ("低危", "中危", "高危", "严重")
VECTORS = ("remote", "local", "adjacent", "physical")


def fail(msg: str) -> int:
    print(f"[-] {msg}")
    return 2


def validate(p: dict) -> list[str]:
    errs = []
    if not str(p.get("name") or "").strip():
        errs.append("name 必填")
    if not str(p.get("description") or "").strip():
        errs.append("description 必填")
    if p.get("risk") not in RISKS:
        errs.append(f"risk 只能是 {'/'.join(RISKS)}")
    if p.get("attack_vector") and p["attack_vector"] not in VECTORS:
        errs.append(f"attack_vector 只能是 {'/'.join(VECTORS)}")
    if not p.get("score") and not p.get("cvssMetricV40") and not p.get("cvssMetricV31"):
        errs.append("建议补 score + cvssMetricV40（否则平台分值为 0，影响研判/周报口径）")
    for k in ("product", "platform", "affected_versions", "fixed_version", "reference_link"):
        if p.get(k) is not None and not isinstance(p.get(k), list):
            errs.append(f"{k} 必须是数组")
    return errs


def show(p: dict) -> None:
    print("=" * 72)
    print("即将提交的 AVE 漏洞记录（请逐项核对）")
    print("=" * 72)
    rows = [
        ("漏洞名称", p.get("name")),
        ("风险等级", p.get("risk")),
        ("厂商", p.get("vendor")),
        ("分类", p.get("category")),
        ("产品", "、".join(p.get("product") or [])),
        ("平台", "、".join(p.get("platform") or [])),
        ("受影响版本", "；".join(p.get("affected_versions") or [])),
        ("修复版本", "、".join(p.get("fixed_version") or [])),
        ("公开时间", p.get("publish_time")),
        ("利用方式", p.get("attack_vector")),
        ("触发条件", p.get("trigger_condition")),
        ("参考链接", "\n              ".join(p.get("reference_link") or [])),
        ("漏洞描述", p.get("description")),
    ]
    for k, v in rows:
        if v in (None, "", []):
            continue
        print(f"  {k:<8}: {v}")
    for k in ("score", "cwes", "cvssMetricV40", "cvssMetricV31", "cvssMetricV2"):
        v = p.get(k)
        if v not in (None, "", [], {}):
            print(f"  {k:<10}: {json.dumps(v, ensure_ascii=False)[:100]}")
    patch = (p.get("patch_info") or {}).get("patch") or []
    mitig = (p.get("patch_info") or {}).get("mitigation") or []
    if patch:
        print(f"  补丁信息  : {len(patch)} 条")
        for x in patch:
            print(f"    - {x.get('patch_name')}: {str(x.get('patch_description') or '')[:80]}")
    if mitig:
        print(f"  缓解措施  : {len(mitig)} 条")


def main() -> int:
    ap = argparse.ArgumentParser(description="AVE 漏洞记录申请（默认 dry-run）")
    ap.add_argument("--payload", required=True, help="字段 JSON 文件")
    ap.add_argument("--confirm", action="store_true", help="用户确认后提交（不加=仅预览）")
    ap.add_argument("--api-key", default=os.environ.get("AVE_API_KEY", ""), help="默认读 AVE_API_KEY 环境变量")
    args = ap.parse_args()

    try:
        payload = json.load(open(args.payload, encoding="utf-8"))
    except Exception as e:
        return fail(f"payload 读取失败：{e}")

    errs = validate(payload)
    if errs:
        for e in errs:
            print(f"[-] {e}")
        return 2

    show(payload)

    if not args.confirm:
        print("\n[DRY-RUN] 以上字段未提交。核对无误后加 --confirm 再执行。")
        return 0

    key = (args.api_key or "").strip()
    if not key:
        return fail("缺少 API Key：请设置环境变量 AVE_API_KEY（禁止写进文件）")

    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(API, data=data, method="POST")
    req.add_header("api-key", key)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            body = r.read().decode("utf-8", "replace")
            print("\n[提交结果]", r.status, body)
            try:
                j = json.loads(body)
                if j.get("code") == 200:
                    print(f"[+] AVE 编号：{j.get('data', {}).get('id')}")
            except Exception:
                pass
            return 0 if r.status == 200 else 1
    except urllib.error.HTTPError as e:
        return fail(f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}")
    except Exception as e:
        return fail(f"请求失败：{e}")


if __name__ == "__main__":
    sys.exit(main())
