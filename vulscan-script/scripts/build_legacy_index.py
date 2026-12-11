#!/usr/bin/env python3
# 往期漏洞扫描脚本库 + 知识库清单联合索引器
# 产出：软件 → (知识库条目, 检测方式分布) + (已有脚本, 提取逻辑渠道, 锚点) 的合并索引
import os
import re
import sys
import json
import collections
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


sys.stdout.reconfigure(encoding="utf-8", errors="replace")

LIB = str(ROOT / 'vulscan-script' / 'emergency-vuls-rules')
XLS = os.path.join(LIB, "emergency_vul_data.xls")
OUT_MD = str(ROOT / 'vulscan-script' / 'references' / 'legacy-script-index.md')
OUT_JSON = str(ROOT / 'vulscan-script' / 'references' / 'legacy-script-index.json')

CHANNEL_PATTERNS = {
    "dpkg": r"dpkg\s+-l",
    "rpm": r"rpm\s+-qa",
    "pip": r"pip3?\s+show",
    "npm": r"npm\s+(list|ls)",
    "gem": r"gem\s+list",
    "registry_uninstall": r"DisplayVersion",
    "host_file": r"read_file_head|read_first_line",
    "proc_cmdline_cwd": r"/proc.*cmdline|/proc.*cwd",
    "jar_maps_fd": r"/proc.*maps|/proc.*/fd",
    "docker": r"docker\s+(ps|images|exec)",
    "podman": r"podman\s+(ps|images|exec)",
    "nerdctl": r"nerdctl",
    "crictl": r"crictl",
    "wsl": r"wsl\s+-[dl]",
    "wmic_cim": r"wmic\s+process|Get-CimInstance",
    "cli_version": r"--version",
}

def norm_sw(name):
    s = (name or "").lower().strip()
    # 脚本侧标题常带编号前缀与通用后缀，剥掉以对齐知识库软件名
    s = re.sub(r"^(cve|ave|cnvd|cnnvd|sdvd|cvei)[-\s]?\S+\s+", "", s)
    s = re.sub(r"(vuln\w*|vulnerability|scan|vuls|version|script|远程代码执行|漏洞)\s*", " ", s)
    s = re.sub(r"^(apache|the)\s+", "", s)  # 厂商前缀宽松化
    return re.sub(r"[\s_\-()（）.:;]", "", s)

def analyze_script(path):
    try:
        src = open(path, encoding="utf-8", errors="ignore").read()
    except Exception:
        return None
    rec = {}
    m = re.search(r"#\s*name[：:]\s*([^\n]+)", src)
    rec["title"] = m.group(1).strip() if m else ""
    m = re.search(r'APP_NAME\s*=\s*"([^"]+)"', src)
    rec["app"] = m.group(1).strip() if m else ""
    rec["channels"] = [n for n, p in CHANNEL_PATTERNS.items() if re.search(p, src)]
    anchors = set()
    for am in re.finditer(r'"([\w.@-]*(?:composer\.lock|installed\.json|VERSION|package\.json|pom\.xml|build\.gradle|\.gemspec|go\.mod|Cargo\.toml|version\.txt|RELEASE|CHANGES|server\.xml|web\.xml|Dockerfile)[\w.@-]*)"', src):
        anchors.add(am.group(1))
    rec["anchors"] = sorted(anchors)[:8]
    return rec

def load_kb():
    """知识库 xls：影响软件 → 条目数/检测方式分布/样例编号"""
    import xlrd
    wb = xlrd.open_workbook(XLS)
    s = wb.sheet_by_index(0)
    hdr = [str(c.value).strip() for c in s.row(0)]
    def col(name_prefix):
        for i, h in enumerate(hdr):
            if h.startswith(name_prefix):
                return i
        return None
    c_sw = col("影响软件")
    c_id = col("漏洞编号")
    c_ver = col("影响版本")
    c_fix = col("fixVersion")
    c_method = col("检测方式")
    kb = collections.defaultdict(lambda: {"total": 0, "ver_cmp": 0, "poc": 0, "ids": [], "samples": []})
    for r in range(1, s.nrows):
        row = s.row_values(r)
        sw = str(row[c_sw] or "").strip() if c_sw is not None else ""
        if not sw:
            continue
        # 影响软件可能是逗号分隔多个
        for one in re.split(r"[,，;、/]", sw):
            one = one.strip()
            if not one:
                continue
            key = norm_sw(one)
            if not key:
                continue
            e = kb[key]
            e["name"] = one
            e["total"] += 1
            method = str(row[c_method]).strip() if c_method is not None else ""
            if method.startswith("1"):
                e["ver_cmp"] += 1
            elif method.startswith("2"):
                e["poc"] += 1
            vid = str(row[c_id]).strip() if c_id is not None else ""
            if vid and len(e["ids"]) < 5:
                e["ids"].append(vid)
            if len(e["samples"]) < 2:
                e["samples"].append("{}={}".format(
                    str(row[c_ver]).strip()[:40] if c_ver is not None else "",
                    str(row[c_fix]).strip()[:40] if c_fix is not None else ""))
    return kb

def main():
    kb = load_kb()
    scripts = collections.defaultdict(lambda: {"cves": [], "platforms": set(), "channels": set(), "anchors": set(), "paths": []})
    n_files = 0
    for dirpath, dirnames, filenames in os.walk(os.path.join(LIB, "python")):
        if "vuls.py" not in filenames:
            continue
        n_files += 1
        path = os.path.join(dirpath, "vuls.py")
        platform = "windows" if "win" in os.path.basename(dirpath).lower() else "linux"
        cve_dir = ""
        for part in path.split(os.sep):
            if re.match(r"(CVE|AVE|CNVD|CNNVD|SDVD)-", part, re.I):
                cve_dir = part
                break
        rec = analyze_script(path)
        if not rec:
            continue
        sw = rec["app"] or rec["title"]
        key = norm_sw(sw)
        if not key:
            continue
        e = scripts[key]
        e["name"] = sw
        if cve_dir:
            e["cves"].append(cve_dir)
        entry_path = os.path.relpath(path, LIB).replace("\\", "/")
        e["paths"].append(entry_path)
        e["platforms"].add(platform)
        e["channels"].update(rec["channels"])
        e["anchors"].update(rec["anchors"])

    allkeys = sorted(set(kb.keys()) | set(scripts.keys()))
    lines = []
    lines.append("# 往期漏洞扫描脚本 + 知识库联合索引（自动生成）")
    lines.append("")
    lines.append("生成时间：2026-11-11；脚本库：emergency-vuls-rules\\python；知识库：emergency_vul_data.xls")
    lines.append("")
    lines.append("用法：新 CVE 拿到影响软件后先查本表——**知识库已有条目**说明版本矩阵有先例；")
    lines.append("**已有脚本**说明提取逻辑有先例，打开样例脚本复制 detect_* / version_from_*_root / is_*_root，只改版本条件。")
    lines.append("（软件名经过归一化匹配；找不到时试厂商名/产品名片段）")
    lines.append("")
    lines.append("| 软件 | 知识库条目 | 版本比对类 | POC类 | 已有脚本CVE数 | 平台 | 检测渠道 | 版本锚点 | 样例脚本 |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    both = 0
    for key in allkeys:
        k = kb.get(key)
        sc = scripts.get(key)
        # 名称优先取知识库软件名（干净），脚本标题兜底
        if k:
            name = k["name"]
        elif sc:
            name = sc["name"]
        else:
            name = key
        if sc and not k:
            name = re.sub(r"^(cve|ave|cnvd|cnnvd|sdvd)[-\s]?\S+\s*", "", sc["name"], flags=re.I)
            name = re.sub(r"\s*(vuln\w*|vulnerability|vuls|scan|version|script)\s*", " ", name, flags=re.I).strip()
        kb_total = k["total"] if k else 0
        kb_vc = k["ver_cmp"] if k else 0
        kb_poc = k["poc"] if k else 0
        if k and sc:
            both += 1
        ncves = len(set(sc["cves"])) if sc else 0
        plats = "/".join(sorted(sc["platforms"])) if sc else "-"
        chans = ", ".join(sorted(sc["channels"])) if sc else "-"
        anchors = ", ".join(sorted(sc["anchors"])[:5]) if sc else "-"
        sample = sc["paths"][0] if sc else "-"
        lines.append("| {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
            name, kb_total, kb_vc, kb_poc, ncves, plats, chans, anchors, sample))
    lines.append("")
    lines.append("统计：软件条目 {}（知识库 {} / 脚本库 {}），两库均有 {}；vuls.py {} 个；知识库行数 {}。".format(
        len(allkeys), len(kb), len(scripts), both, n_files, "7816"))
    open(OUT_MD, "w", encoding="utf-8", newline="\n").write("\n".join(lines))
    json_out = {
        "kb": {k: {"name": v["name"], "total": v["total"], "ver_cmp": v["ver_cmp"],
                   "poc": v["poc"], "ids": v["ids"], "samples": v["samples"]} for k, v in kb.items()},
        "scripts": {k: {"name": v["name"], "cves": sorted(set(v["cves"])),
                        "platforms": sorted(v["platforms"]), "channels": sorted(v["channels"]),
                        "anchors": sorted(v["anchors"]), "paths": v["paths"]} for k, v in scripts.items()},
    }
    open(OUT_JSON, "w", encoding="utf-8", newline="\n").write(json.dumps(json_out, ensure_ascii=False, indent=1))
    print("kb entries:", len(kb))
    print("script entries:", len(scripts))
    print("both:", both)
    print("md:", OUT_MD)

if __name__ == "__main__":
    main()
