#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""无 CVE 编号漏洞采集（原型）：GHSA 24h 窗口 + OSV 增量清单，过滤无 CVE，打分落 pending_nocve.json。

用法：
  python collect_nocve.py            # 默认 GHSA 近 24h
  python collect_nocve.py --hours 6  # 自定义窗口
输出：E:\\AI-应急响应\\skills\\daily-vuln-brief\\watch\\state\\pending_nocve.json
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[4]


sys.stdout.reconfigure(encoding="utf-8", errors="replace")

STATE = str(ROOT / 'skills' / 'daily-vuln-brief' / 'watch' / 'state')
OUT = os.path.join(STATE, "pending_nocve.json")
WATERMARK = os.path.join(STATE, "nocve_watermark.json")

ECOSYSTEMS = ("Maven", "npm", "PyPI", "Go", "crates.io", "NuGet", "Packagist", "Erlang")

CN_SOURCES = ("安全客", "微步", "公众号转发")

HOT_WORDS = [
    "oauth", "saml", "jwt", "token", "authentication", "authorization", "bypass",
    "deserial", "rce", "remote code", "command injection", "ssrf", "path traversal",
    "sql injection", "upload", "proxy", "gateway", "admin", "management", "console",
    "kubernetes", "docker", "container", "ci/cd", "jenkins", "gitlab", "registry",
    "rabbitmq", "kafka", "redis", "nginx", "apache", "spring", "tomcat", "log4j",
    "xxe", "csrf", "privilege", "sandbox escape", "sandbox",
]

UA = {"User-Agent": "dsh-nocve-watch/0.1", "Accept": "application/vnd.github+json"}


def get_json(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def score(rec: dict) -> tuple[int, list[str]]:
    """0-100 粗排：影响面 40 + 可增补性 40 + 时效催化 20。"""
    s, why = 0, []
    sev = (rec.get("severity") or "").lower()
    if sev == "critical":
        s += 20
        why.append("厂商定级 critical")
    elif sev == "high":
        s += 12
        why.append("厂商定级 high")
    text = ((rec.get("summary") or "") + " " + " ".join(rec.get("cwes") or [])).lower()
    hits = [w for w in HOT_WORDS if w in text]
    if hits:
        s += min(20, 8 + 3 * len(hits))
        why.append("命中热点词：" + ", ".join(hits[:4]))
    if rec.get("source") in CN_SOURCES:
        cn_hits = [w for w in CN_KEYWORDS if w in text]
        s += min(30, 10 + 5 * len(cn_hits))
        if cn_hits:
            why.append("国内源关键词：" + ", ".join(cn_hits[:4]))
    if rec.get("affected"):
        s += 15
        why.append("有明确受影响区间")
    if rec.get("ecosystem") in ("Maven", "npm", "PyPI", "Go", "crates.io", "NuGet"):
        s += 10
        why.append("主流包生态（部署面广）")
    if rec.get("poc"):
        s += 15
        why.append("已有公开 PoC/模板")
    if rec.get("references"):
        s += min(5, len(rec["references"]))
    return min(100, s), why


def collect_ghsa(hours: int) -> list[dict]:
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%d")
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    out = []
    page = 1
    while page <= 5:
        url = (f"https://api.github.com/advisories?updated={since}..{today}"
               f"&per_page=100&page={page}&direction=desc")
        try:
            data = get_json(url)
        except Exception as e:
            print(f"[ghsa] page{page} 失败: {e}")
            break
        if not data:
            break
        for a in data:
            if a.get("cve_id"):
                continue
            if a.get("withdrawn_at"):
                continue
            cwes = [c.get("cwe_id") for c in (a.get("cwes") or []) if c.get("cwe_id")]
            vulns = a.get("vulnerabilities") or []
            rec = {
                "source": "GHSA",
                "id": a.get("ghsa_id"),
                "aliases": [i.get("value") for i in (a.get("identifiers") or [])],
                "summary": a.get("summary"),
                "severity": a.get("severity"),
                "published": a.get("published_at"),
                "updated": a.get("updated_at"),
                "cwes": cwes,
                "ecosystem": (vulns[0].get("package", {}) or {}).get("ecosystem") if vulns else None,
                "package": (vulns[0].get("package", {}) or {}).get("name") if vulns else None,
                "affected": [v.get("vulnerable_version_range") for v in vulns if v.get("vulnerable_version_range")],
                "references": [r.get("url") for r in (a.get("references") or [])][:5],
            }
            rec["score"], rec["why"] = score(rec)
            out.append(rec)
        page += 1
    print(f"[ghsa] 无 CVE 记录 {len(out)} 条（窗口 {since}..{today}）")
    return out


def collect_osv(hours: int) -> list[dict]:
    """OSV modified_id.csv 是倒序时间戳清单，取水位之后的记录再按需拉详情。"""
    wm = {}
    if os.path.exists(WATERMARK):
        try:
            wm = json.load(open(WATERMARK, encoding="utf-8"))
        except Exception:
            wm = {}
    last = wm.get("last_ts")
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S")
    url = "https://storage.googleapis.com/osv-vulnerabilities/modified_id.csv"
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=60) as r:
            text = r.read().decode("utf-8", "replace")
    except Exception as e:
        print(f"[osv] 清单拉取失败: {e}")
        return []
    picked = []
    for line in text.splitlines()[:20000]:
        parts = line.split(",")
        if len(parts) != 2:
            continue
        ts, path = parts[0], parts[1]
        if last and ts <= last:
            break
        eco = path.split("/", 1)[0]
        if eco not in ECOSYSTEMS:
            continue
        picked.append((ts, path))
        if len(picked) >= 200:
            break
    print(f"[osv] 水位后目标生态变更 {len(picked)} 条（水位 {last}）")
    out = []
    for ts, path in picked[:100]:
        vid = path.split("/", 1)[1]
        try:
            rec = get_json(f"https://api.osv.dev/v1/vulns/{vid}")
        except Exception:
            continue
        if rec.get("withdrawn"):
            continue
        if str(rec.get("id") or "").upper().startswith("MAL-"):
            continue
        aliases = rec.get("aliases") or []
        if any(a.startswith("CVE-") for a in aliases):
            continue
        affected = []
        for a in rec.get("affected") or []:
            for r in a.get("ranges") or []:
                affected.append(str(r.get("events")))
        item = {
            "source": "OSV",
            "id": rec.get("id"),
            "aliases": aliases,
            "summary": rec.get("summary") or (rec.get("details") or "")[:120],
            "severity": None,
            "published": rec.get("published"),
            "updated": rec.get("modified"),
            "cwes": [],
            "ecosystem": path.split("/", 1)[0],
            "package": (rec.get("affected") or [{}])[0].get("package", {}).get("name"),
            "affected": affected[:3],
            "references": [r.get("url") for r in (rec.get("references") or [])][:5],
        }
        item["score"], item["why"] = score(item)
        out.append(item)
    if picked:
        wm["last_ts"] = picked[0][0]
        json.dump(wm, open(WATERMARK, "w", encoding="utf-8"), ensure_ascii=False)
    return out



CN_FEEDS = [
    ("安全客", "https://api.anquanke.com/data/v1/rss"),
]

CN_KEYWORDS = ("漏洞", "CVE", "GHSA", "复现", "未授权", "绕过", "注入", "RCE",
               "反序列化", "提权", "0day", "0-day", "在野", "预警")


def collect_cn_feeds(limit: int = 20) -> list[dict]:
    """国内安全媒体 RSS：目前安全客可抓；微步在线公众号无公开接口（见下方 note）。"""
    out = []
    for name, url in CN_FEEDS:
        try:
            req = urllib.request.Request(url, headers=UA)
            raw = urllib.request.urlopen(req, timeout=30).read()
            root = ET.fromstring(raw)
        except Exception as e:
            print(f"[cn:{name}] 抓取失败: {e}")
            continue
        items = root.findall(".//item")
        hit = 0
        for it in items[:60]:
            title = (it.findtext("title") or "").strip()
            link = (it.findtext("link") or "").strip()
            pub = (it.findtext("pubDate") or "").strip()
            if not title or not any(k in title for k in CN_KEYWORDS):
                continue
            rec = {
                "source": name,
                "id": link or title,
                "aliases": [],
                "summary": title,
                "severity": None,
                "published": pub,
                "updated": pub,
                "cwes": [],
                "ecosystem": None,
                "package": None,
                "affected": [],
                "references": [link] if link else [],
            }
            rec["score"], rec["why"] = score(rec)
            out.append(rec)
            hit += 1
        print(f"[cn:{name}] 命中 {hit}/{len(items)} 条")
    if out:
        print("[cn] 微步在线微信公众号无公开抓取接口（搜狗微信已不可用），"
              "需靠飞书群转发或微步企业 API 接入；脚本侧已留位。")
    return out[:limit]


INBOX_CN = os.path.join(STATE, "inbox_cn")


def collect_inbox(limit: int = 20) -> list[dict]:
    """公众号/微步等无法抓取的来源：把文章正文粘进 watch/state/inbox_cn/*.md 即被采集。"""
    out = []
    if not os.path.isdir(INBOX_CN):
        return out
    for fn in sorted(os.listdir(INBOX_CN)):
        if not fn.lower().endswith((".md", ".txt")):
            continue
        path = os.path.join(INBOX_CN, fn)
        try:
            txt = io.open(path, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        title = (txt.lstrip("\ufeff").strip().splitlines()[0][:120] if txt.strip() else fn)
        rec = {
            "source": "公众号转发",
            "id": fn,
            "aliases": [],
            "summary": title,
            "severity": None,
            "published": None,
            "updated": None,
            "cwes": [],
            "ecosystem": None,
            "package": None,
            "affected": [],
            "references": [path],
        }
        rec["score"], rec["why"] = score(rec)
        out.append(rec)
    if out:
        print(f"[inbox] 转发落盘 {len(out)} 条")
    return out[:limit]

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--limit", type=int, default=30)
    ap.add_argument("--cn", action="store_true", help="额外抓国内安全媒体 RSS")
    args = ap.parse_args()
    os.makedirs(STATE, exist_ok=True)
    items = collect_ghsa(args.hours) + collect_osv(args.hours)
    if args.cn:
        items += collect_cn_feeds()
        items += collect_inbox()
    seen, merged = set(), []
    for it in sorted(items, key=lambda x: -x["score"]):
        if str(it.get("id") or "").upper().startswith("MAL-"):
            continue
        key = ((it["package"] + "|" + str(it.get("affected") or "")) if it.get("package") else str(it.get("id")))
        idk = str(it.get("id") or "")
        if key in seen or idk in seen:
            continue
        seen.add(key)
        seen.add(idk)
        merged.append(it)
    top = merged[: args.limit]
    json.dump({"generated": datetime.now(timezone.utc).isoformat(), "count": len(merged), "items": top},
              open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"[done] 合并后 {len(merged)} 条，落盘 top {len(top)} -> {OUT}")
    for it in top[:10]:
        print(f"  {it['score']:3d} {it['id']} {it['ecosystem']}/{it['package']} | {str(it['summary'])[:60]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
