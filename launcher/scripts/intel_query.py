#!/usr/bin/env python3
"""本地漏洞情报库查询（离线 SQLite，0 网络、毫秒级）。

数据来自 DPI 项目的 nvd_poc_sync（`data/cve_poc.db`）：
  nvd_cves       NVD 全量记录（raw_json 内是完整 NVD JSON）
  cisa_kev       CISA 已知被利用目录
  artifacts      exploitdb / metasploit / nuclei / GitHub PoC 等制品（含本地文件路径）

用法：
  python intel_query.py --cve CVE-2021-44228 [--limit 10] [--content-bytes 2000] [--json]
  python intel_query.py --cve CVE-2021-44228 --no-content
  python intel_query.py --stats                 # 库整体状态

职责：研判/规则生成前的「第 0 步取证」。命中就以本地为准，缺字段再联网。

退出码：0 查到；3 库不存在；4 查无此编号。
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parents[1]

DB_CANDIDATES = [
    os.environ.get("LOCAL_INTEL_DB", ""),
    # 2026-12-11：优先用项目内自带的库（从 DPI 整体搬入，gitignored），换机器不依赖 D:\test\DPI
    str(PROJECT_ROOT / "data" / "intel" / "nvd_poc_sync" / "data" / "cve_poc.db"),
    str(PROJECT_ROOT / "data" / "intel" / "cve_poc.db"),
    str(Path(os.environ.get("DPI_HOME", "")) / "nvd_poc_sync" / "data" / "cve_poc.db") if os.environ.get("DPI_HOME") else "",
    str(PROJECT_ROOT.parent / "DPI" / "nvd_poc_sync" / "data" / "cve_poc.db"),
    str(PROJECT_ROOT.parent.parent / "DPI" / "nvd_poc_sync" / "data" / "cve_poc.db"),
    str(PROJECT_ROOT / "nvd_poc_sync" / "data" / "cve_poc.db"),
]

POC_TAGS = ("exploit",)   # 只认真正的利用标签；Patch/Vendor Advisory 不算（MSRC update-guide 就是典型误判）


def content_roots(db: Path) -> list[Path]:
    """POC 文件（local_path 是相对路径）可能所在的根目录，按优先级排。

    库里 local_path 形如 ``data/trusted/exploitdb/...``，是相对 nvd_poc_sync 根目录的。
    项目内复制库时内容仍在 DPI 目录，所以这里多给几个候选，命中第一个存在的。
    """
    roots: list[Path] = []
    env = os.environ.get("LOCAL_POC_ROOT", "")
    if env:
        roots.append(Path(env))
    roots += [db.parent.parent, db.parent, PROJECT_ROOT / "data" / "intel", PROJECT_ROOT]
    if os.environ.get("DPI_HOME"):
        roots.append(Path(os.environ["DPI_HOME"]) / "nvd_poc_sync")
    roots += [
        PROJECT_ROOT.parent / "DPI" / "nvd_poc_sync",
        PROJECT_ROOT.parent.parent / "DPI" / "nvd_poc_sync",
    ]
    return roots


def resolve_local(local: str, roots: list[Path]) -> Path:
    p = Path(local)
    if p.is_absolute():
        return p
    for r in roots:
        c = r / local
        try:
            if c.is_file():
                return c
        except OSError:
            continue
    return roots[0] / local


def find_db(explicit: str = "") -> Path | None:
    for c in ([explicit] if explicit else []) + DB_CANDIDATES:
        if c and Path(c).is_file():
            return Path(c)
    return None


def connect(db: Path) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=30)
    con.row_factory = sqlite3.Row
    return con


def _first(d: dict, *keys, default=None):
    cur = d
    for k in keys:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k)
        if cur is None:
            return default
    return cur


def parse_nvd(raw_json: str) -> dict:
    try:
        j = json.loads(raw_json or "{}")
    except Exception:
        return {}
    cve = j.get("cve") or j.get("containers", {}).get("cna") or {}
    descs = cve.get("descriptions") or []
    desc_en = next((d.get("value") for d in descs if str(d.get("lang", "")).lower().startswith("en")), "")
    desc_any = desc_en or (descs[0].get("value") if descs else "")

    # CVSS：兼容 v4.0 / v3.1 / v3.0 / v2
    metrics = cve.get("metrics") or {}
    cvss = {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        for m in arr:
            data = m.get("cvssData") or {}
            if data.get("baseScore") is not None:
                cvss = {
                    "version": data.get("version") or key,
                    "baseScore": data.get("baseScore"),
                    "baseSeverity": data.get("baseSeverity") or m.get("baseSeverity") or "",
                    "vector": data.get("vectorString") or "",
                }
                break
        if cvss:
            break

    weaknesses = cve.get("weaknesses") or []
    cwes = []
    for w in weaknesses:
        for d in w.get("description") or []:
            if d.get("value"):
                cwes.append(d["value"])

    refs = []
    for r in cve.get("references") or []:
        url = r.get("url") or ""
        if not url:
            continue
        tags = [str(t) for t in (r.get("tags") or [])]
        low = url.lower()
        poc_like = any(t.lower() in POC_TAGS for t in tags) or any(
            k in low for k in ("exploit-db", "packetstormsecurity", "github.com/", "gitlab.com/", "/poc", "poc-", "nuclei", "metasploit")
        )
        refs.append({"url": url, "tags": tags, "poc_like": poc_like})
    refs.sort(key=lambda x: (not x["poc_like"],))
    return {
        "description": desc_any,
        "description_en": desc_en,
        "cvss": cvss,
        "cwes": sorted(set(cwes)),
        "references": refs[:20],
        "reference_count": len(refs),
        "poc_like_reference_count": sum(1 for r in refs if r["poc_like"]),
    }


def read_snippet(path: Path, max_bytes: int) -> str:
    try:
        if not path.is_file():
            return ""
        size = path.stat().st_size
        with path.open("rb") as f:
            raw = f.read(max(0, max_bytes))
        text = raw.decode("utf-8", errors="replace")
        if size > max_bytes:
            text += f"\n…（已截断，原文件 {size} 字节）"
        return text
    except Exception:
        return ""


def query(db: Path, cve: str, limit: int, content_bytes: int) -> dict:
    con = connect(db)
    out = {"ok": True, "cve": cve, "db": str(db), "nvd": None, "kev": None, "artifacts": [], "summary": {}}
    try:
        row = con.execute("SELECT published, last_modified, vuln_status, raw_json FROM nvd_cves WHERE cve_id=?", (cve,)).fetchone()
        if row:
            nvd = parse_nvd(row["raw_json"])
            nvd.update({"published": row["published"], "lastModified": row["last_modified"], "vulnStatus": row["vuln_status"]})
            out["nvd"] = nvd

        k = con.execute("SELECT * FROM cisa_kev WHERE cve_id=?", (cve,)).fetchone()
        if k:
            out["kev"] = {
                "in_kev": True, "vendor": k["vendor_project"], "product": k["product"],
                "name": k["vulnerability_name"], "date_added": k["date_added"],
                "ransomware": k["known_ransomware_campaign_use"], "due_date": k["due_date"],
                "required_action": k["required_action"],
            }

        roots = content_roots(db)
        arts = con.execute(
            "SELECT source, artifact_type, title, url, local_path, trust_level, content_downloaded, quarantined "
            "FROM artifacts WHERE cve_id=? ORDER BY CASE trust_level WHEN 'trusted_source' THEN 0 ELSE 1 END, source LIMIT ?",
            (cve, max(1, limit)),
        ).fetchall()
        for a in arts:
            local = a["local_path"] or ""
            abs_path = resolve_local(local, roots) if local else Path(local)
            item = {
                "source": a["source"], "type": a["artifact_type"], "title": a["title"],
                "url": a["url"], "local_path": str(abs_path) if local else "",
                "exists": bool(local) and abs_path.is_file(),
                "trust": a["trust_level"], "quarantined": bool(a["quarantined"]),
            }
            if content_bytes and item["exists"] and not item["quarantined"]:
                item["content"] = read_snippet(abs_path, content_bytes)
            out["artifacts"].append(item)

        sources = sorted({a["source"] for a in out["artifacts"]})
        out["summary"] = {
            "has_nvd": bool(out["nvd"]),
            "in_kev": bool(out["kev"]),
            "poc_count": len(out["artifacts"]),
            "sources": sources,
            "has_local_poc": any(a["exists"] and not a["quarantined"] for a in out["artifacts"]),
            "has_poc_like_reference": bool(out["nvd"] and out["nvd"].get("poc_like_reference_count", 0)),
        }
    finally:
        con.close()

    if not out["nvd"] and not out["kev"] and not out["artifacts"]:
        out["ok"] = False
        out["err"] = f"本地情报库查无此编号：{cve}"
    return out


def stats(db: Path) -> dict:
    con = connect(db)
    try:
        def one(sql):
            try:
                return con.execute(sql).fetchone()[0]
            except Exception:
                return None
        return {
            "ok": True, "db": str(db),
            "nvd_cve_count": one("SELECT count(*) FROM nvd_cves"),
            "artifact_count": one("SELECT count(*) FROM artifacts"),
            "artifact_cve_count": one("SELECT count(DISTINCT cve_id) FROM artifacts"),
            "kev_count": one("SELECT count(*) FROM cisa_kev"),
            "by_source": {r[0]: r[1] for r in con.execute("SELECT source, count(*) FROM artifacts GROUP BY source ORDER BY 2 DESC")},
        }
    finally:
        con.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="本地漏洞情报库查询（离线 SQLite）")
    ap.add_argument("--cve", help="漏洞编号，如 CVE-2021-44228")
    ap.add_argument("--db", default="", help="cve_poc.db 路径（默认自动探测）")
    ap.add_argument("--limit", type=int, default=10, help="最多返回 POC 制品数（默认 10）")
    ap.add_argument("--content-bytes", type=int, default=2000, help="每条 POC 正文片段字节数（0=不返回正文）")
    ap.add_argument("--no-content", action="store_true", help="不返回 POC 正文")
    ap.add_argument("--stats", action="store_true", help="输出库整体状态")
    ap.add_argument("--pretty", action="store_true", help="缩进输出")
    args = ap.parse_args()

    db = find_db(args.db)
    if not db:
        print(json.dumps({"ok": False, "err": "未找到本地情报库 cve_poc.db（可用 --db 或环境变量 LOCAL_INTEL_DB 指定）"},
                         ensure_ascii=False))
        return 3
    try:
        data = stats(db) if args.stats else query(db, (args.cve or "").strip().upper(), args.limit,
                                                 0 if args.no_content else args.content_bytes)
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"ok": False, "err": f"{type(e).__name__}: {e}", "db": str(db)}, ensure_ascii=False))
        return 2
    print(json.dumps(data, ensure_ascii=False, indent=2 if args.pretty else None))
    return 0 if data.get("ok") else (4 if not args.stats else 0)


if __name__ == "__main__":
    if sys.platform == "win32":
        for s in (sys.stdout, sys.stderr):
            try:
                s.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    raise SystemExit(main())
