#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""KEV / CVSS 10.0 日更采集：只读 Base 与公开源，产出待研判清单。

用法：
  python collect.py [--days 7] [--out state/pending.json] [--no-cache]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CFG = json.load(open(os.path.join(ROOT, "config.json"), encoding="utf-8"))
NODE = shutil.which("node") or "node"
RUN = os.path.expandvars(r'%APPDATA%\npm\node_modules\@larksuite\cli\scripts\run.js')


def lark(*args, timeout=180):
    p = subprocess.run([NODE, RUN, *args], capture_output=True, timeout=timeout)
    out = (p.stdout or b"").decode("utf-8", "replace")
    try:
        return json.loads(out)
    except Exception:
        raise RuntimeError(out[:500] or (p.stderr or b"").decode("utf-8", "replace")[:500])


def base_rows(base, table, fields):
    """fields: name -> field_id. Returns list of dicts."""
    rows = []
    offset = 0
    while True:
        j = lark("base", "+record-list", "--base-token", base, "--table-id", table,
                 "--limit", "200", "--offset", str(offset), "--format", "json")
        d = j.get("data") or {}
        ids = d.get("field_id_list") or []
        batch = d.get("data") or []
        for row in batch:
            rec = {}
            for name, fid in fields.items():
                if fid in ids:
                    v = row[ids.index(fid)]
                    if isinstance(v, list):
                        v = [x.get("text", x) if isinstance(x, dict) else x for x in v]
                    rec[name] = v
            rows.append(rec)
        if not d.get("has_more") or not batch:
            break
        offset += len(batch)
    return rows


def first_text(v):
    if isinstance(v, list):
        return str(v[0]) if v else ""
    return str(v or "")


def fetch_json(url, headers=None, timeout=180, retries=2):
    """用 curl 拉大 JSON，避免 urllib IncompleteRead / 分页过慢。"""
    h = dict(headers or {"User-Agent": "mozilla/5.0"})
    h["Connection"] = "close"
    args = ["curl.exe", "-sS", "--noproxy", "*", "--max-time", str(max(30, timeout))]
    for k, v in h.items():
        args += ["-H", f"{k}: {v}"]
    args.append(url)
    last = None
    for attempt in range(retries):
        p = subprocess.run(args, capture_output=True, timeout=timeout + 30)
        if p.returncode == 0 and p.stdout:
            try:
                return json.loads(p.stdout.decode("utf-8", "replace"))
            except Exception as e:
                last = e
        else:
            last = RuntimeError((p.stderr or b"").decode("utf-8", "replace")[:300])
        if attempt + 1 < retries:
            time.sleep(2)
    raise last


def kev_data(no_cache=False):
    cache = os.path.join(ROOT, "state", "kev-cache.json")
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    today = dt.date.today().isoformat()
    if not no_cache and os.path.exists(cache):
        try:
            c = json.load(open(cache, encoding="utf-8-sig"))
            if c.get("date") == today:
                return c["data"]
        except Exception:
            pass
    data = fetch_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    json.dump({"date": today, "data": data}, open(cache, "w", encoding="utf-8"), ensure_ascii=False)
    return data


def nvd_full_score(days, max_pages=6):
    key = os.environ.get("NVD_API_KEY", "")
    headers = {"User-Agent": "mozilla/5.0"}
    if key:
        headers["apiKey"] = key
    end = dt.datetime.now(dt.timezone.utc)
    start = end - dt.timedelta(days=days)
    out = {}
    # published + lastModified 两窗口，覆盖新发布与评分更新
    for prefix in ("pub", "lastMod"):
        params = {
            f"{prefix}StartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            f"{prefix}EndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "resultsPerPage": "2000",
        }
        start_index = 0
        for _ in range(max_pages):
            q = dict(params)
            q["startIndex"] = str(start_index)
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(q)
            # 2026-12-09 修（漏采事故）：原来单次失败就 break，等于**整个窗口被跳过**。
            # 实测 pub 窗口 2000/页可以正常拉（200 / 7MB / 2.9s），失败是瞬时 429/断连；
            # 而 pub 窗口一旦跳过，7 天内**新发布**的满分漏洞会全部漏掉（只剩 lastMod 窗口的老漏洞）。
            data = None
            last_err = ""
            for attempt in range(3):
                try:
                    data = fetch_json(url, headers=headers, timeout=180)
                    if data and ("vulnerabilities" in data or "totalResults" in data):
                        break
                    data = None
                    last_err = "空响应"
                except Exception as e:
                    last_err = str(e)[:120]
                    data = None
                if attempt < 2:
                    wait = 20 * (attempt + 1)
                    print("NVD %s page %d 失败（%s），%ds 后重试" % (prefix, start_index, last_err, wait), file=sys.stderr)
                    time.sleep(wait)
            if data is None:
                print("NVD %s page %d 最终失败：%s" % (prefix, start_index, last_err), file=sys.stderr)
                break
            vulns = data.get("vulnerabilities") or []
            for v in vulns:
                c = v.get("cve") or {}
                cve = c.get("id")
                if not cve or c.get("vulnStatus") == "Rejected":
                    continue
                best, ver, vec = 0.0, "", ""
                for metric_key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
                    for m in (c.get("metrics") or {}).get(metric_key, []):
                        score = (m.get("cvssData") or {}).get("baseScore")
                        if isinstance(score, (int, float)) and score > best:
                            best, ver = float(score), metric_key
                            vec = (m.get("cvssData") or {}).get("vectorString", "")
                if best != 10.0:
                    continue
                desc = ""
                for d in c.get("descriptions") or []:
                    if d.get("lang") == "en":
                        desc = d.get("value", "")
                        break
                refs = [r.get("url") for r in (c.get("references") or []) if r.get("url")]
                out[cve] = {
                    "cve": cve, "source": "full", "score": best, "metric": ver,
                    "vector": vec, "published": c.get("published", ""),
                    "lastModified": c.get("lastModified", ""), "description": desc,
                    "references": refs[:20],
                }
            total = int(data.get("totalResults") or 0)
            start_index += len(vulns)
            if not vulns or start_index >= total:
                break
            time.sleep(0.7 if key else 6.5)
        time.sleep(0.7 if key else 6.5)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=int(CFG.get("nvd_days", 7)))
    ap.add_argument("--out", default=os.path.join(ROOT, "state", "pending.json"))
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args()

    kev_rows = base_rows(CFG["base_token"], CFG["kev_table"], {"cve": CFG["kev_cve_field"]})
    full_rows = base_rows(CFG["base_token"], CFG["full_table"], {"cve": CFG["full_cve_field"]})
    kev_have = {first_text(r.get("cve")) for r in kev_rows if first_text(r.get("cve"))}
    full_have = {first_text(r.get("cve")) for r in full_rows if first_text(r.get("cve"))}

    kev = kev_data(args.no_cache)
    kev_items = []
    for v in kev.get("vulnerabilities") or []:
        cve = v.get("cveID")
        if cve and cve not in kev_have:
            kev_items.append({
                "cve": cve, "source": "kev", "kev_date": v.get("dateAdded", ""),
                "name": v.get("vulnerabilityName", ""),
                "vendor": v.get("vendorProject", ""), "product": v.get("product", ""),
                "requiredAction": v.get("requiredAction", ""),
                "notes": v.get("notes", ""), "cwes": v.get("cwes", []),
            })

    full_items = [v for cve, v in nvd_full_score(args.days).items() if cve not in full_have]
    full_items.sort(key=lambda x: x.get("published", ""), reverse=True)

    result = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "base": {"kev_count": len(kev_have), "full_count": len(full_have)},
        "kev": {"missing_count": len(kev_items), "items": kev_items},
        "full": {"missing_count": len(full_items), "items": full_items},
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    json.dump(result, open(args.out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(json.dumps({k: (v if k in ("base", "generated_at") else {"missing_count": v["missing_count"]})
                      for k, v in result.items()}, ensure_ascii=False, indent=2))
    print("out:", args.out)
    # 2026-12-15：向工作台技能流水自报（cron 渠道）——本技能由定时任务驱动，
    # 不经 launcher 派单，skill-calls.jsonl 里计数为 0，技能库总览误显示「从未调用」。
    try:
        import io as _io
        scf = os.path.abspath(os.path.join(ROOT, "..", "..", "launcher", "state", "skill-calls.jsonl"))
        os.makedirs(os.path.dirname(scf), exist_ok=True)
        if os.path.exists(scf) and os.path.getsize(scf) > 1024 * 1024:
            try:
                os.replace(scf, scf.replace(".jsonl", ".1.jsonl"))
            except Exception:
                pass
        with _io.open(scf, "a", encoding="utf-8", newline="") as _f:
            _f.write(json.dumps({
                "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
                "job": "kev-fullscore-daily", "jobTitle": "KEV/满分日更采集",
                "step": 0, "stepKey": "collect", "stepName": "KEV/NVD 满分增量采集",
                "skill": "kev-fullscore-daily", "mode": "cron",
            }, ensure_ascii=False) + "\n")
    except Exception:
        pass


if __name__ == "__main__":
    main()
