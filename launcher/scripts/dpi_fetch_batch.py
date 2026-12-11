#!/usr/bin/env python3
"""DPI 发版：读飞书增补表 + 本周过滤 + 素材探测 → batch-manifest.json（2026-11-25 实测版）

真实表结构（wiki H9HywLabIioLn0k5Qx3cBZ7Vn19 实测）：
  列：[0]发版日期 [1]漏洞编号 [2]漏洞名称 [3]规则内容 [4]POC 链接 [5]POC [6]requirements [7]AI
  lark-cli 返回 {ranges:[{cells:[[{cell_styles,value}]]}]}；必须用 --output-path 才拿到 value

规则（用户定死）：
- 只读不改表；AI 列只读留存
- 只处理本周发版日期的漏洞（默认本 ISO 周；--release-date 可指定，--all-weeks 关闭过滤）
- 已填规则内容且未勾选分析的行，后续一律原样使用

用法：
  python dpi_fetch_batch.py --url "<表>" --out <目录> [--release-date 2026.11.26] [--all-weeks]
"""
from __future__ import annotations

import argparse
import datetime
import glob
import io
import json
import os
import re
import subprocess
import sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

import shutil
# 直接调 node + run.js，绕开 lark-cli.cmd（cmd.exe 会把 payload 里的 % 当变量展开 → 参数损坏）
_RUNJS = next((p for p in [
    r'%APPDATA%\npm\node_modules\@larksuite\cli\scripts\run.js',
    os.path.expandvars(r'%APPDATA%\npm\node_modules\@larksuite\cli\scripts\run.js'),
    __import__('os').path.expandvars(r'%APPDATA%\npm\node_modules\@larksuite\cli\scripts\run.js'),
] if __import__('os').path.exists(p)), None)
_NODE = next((p for p in [
    os.path.expandvars(r'%APPDATA%\npm\node.exe'),
] if __import__('os').path.exists(p)), None) or shutil.which('node') or 'node'
LARK = [_NODE, _RUNJS] if _RUNJS else ['lark-cli']

PCAP_DIR = str(ROOT / 'rule_create' / 'pcap文件')
TASK_DIR = str(ROOT / '任务')
ARCHIVE_DIR = str(ROOT / 'rule_create' / '每周发版规则文件_archive')

COL_ALIAS = {
    'release_date': ['发版日期', '发布日期', '日期', 'date'],
    'cve': ['漏洞编号', 'cve', '编号'],
    'name_zh': ['漏洞名称', '名称', '漏洞名'],
    'rule_text': ['规则内容', '规则'],
    'poc_url': ['poc链接', 'poc 链接', '链接'],
    'poc': ['poc'],
    'requirements': ['requirements', '要求', '备注'],
    'ai': ['ai'],
}


def run(cmd, timeout=300):
    p = subprocess.run(cmd, capture_output=True, timeout=timeout, shell=False)
    return p.returncode, (p.stdout or b'').decode('utf-8', 'replace'), (p.stderr or b'').decode('utf-8', 'replace')


def fetch_sheet(url, sheet_name, rng, sheet_id, out_dir):
    raw = os.path.join(out_dir, 'raw-sheet.json')
    cmd = LARK + ['sheets', '+cells-get', '--url', url, '--range', rng, '--output-path', raw, '--format', 'json']
    if sheet_id:
        cmd += ['--sheet-id', sheet_id]
    elif sheet_name:
        cmd += ['--sheet-name', sheet_name]
    rc, out, err = run(cmd)
    if rc != 0:
        raise RuntimeError('lark-cli 读表失败：' + (err or out)[:400])
    if not os.path.exists(raw):
        raise RuntimeError('未生成 raw-sheet.json；stdout=' + out[:300])
    return json.load(io.open(raw, encoding='utf-8'))


def cells_to_rows(payload):
    best = []
    for rg in (payload.get('ranges') or []):
        cs = rg.get('cells')
        if isinstance(cs, list) and cs:
            rows = []
            for r in cs:
                if isinstance(r, list):
                    rows.append([(c.get('value') if isinstance(c, dict) else c) for c in r])
            if len(rows) > len(best):
                best = rows
    if best:
        return best

    def walk(o):
        nonlocal best
        if isinstance(o, list) and o and all(isinstance(x, list) for x in o[:3]):
            if len(o) > len(best):
                best = [[(c.get('value') if isinstance(c, dict) else c) for c in r] for r in o]
        elif isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(payload)
    return best


def norm_cols(header):
    idx = {}
    for i, h in enumerate(header):
        h2 = re.sub(r'[\s\u3000]+', '', str(h or '')).lower()
        if not h2:
            continue
        for k, aliases in COL_ALIAS.items():
            if k in idx:
                continue
            if any(h2 == a.lower() or h2.startswith(a.lower()) for a in aliases):
                idx[k] = i
                break
    return idx


def iso_week_range(today=None):
    today = today or datetime.date.today()
    monday = today - datetime.timedelta(days=today.weekday())
    return monday, monday + datetime.timedelta(days=6)


def parse_date(v):
    if v is None or v == '':
        return None
    s = str(v).strip()
    m = re.search(r'(20\d{2})[.\-/年](\d{1,2})[.\-/月](\d{1,2})', s)
    if m:
        try:
            return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return None
    if re.fullmatch(r'\d{10,13}', s):
        ts = int(s[:13] if len(s) >= 13 else s + '000')
        return datetime.datetime.fromtimestamp(ts / 1000).date()
    if re.fullmatch(r'\d{5}(\.\d+)?', s):
        try:
            return datetime.date(1899, 12, 30) + datetime.timedelta(days=int(float(s)))
        except Exception:
            return None
    return None


def find_pcap(cve):
    """按「真实复现优先」排序挑 pcap（2026-11-25 修）

    优先级：
      1) 真实复现流量：任务目录下 03-traffic / pcap正本 / 02-reproduce 里的包
      2) 其它任务产物（exploit/reproduce 抓的包）
      3) 规则生产线生成的合成包（dpi_rulegen / 09-rulegen / pcap文件 / 归档 / 过程）
    —— 之前只按大小排序，结果 22KB 的合成包（多会话）压过 10KB 的真实复现包。
    """
    pats = [
        os.path.join(PCAP_DIR, cve + '*.pcap'),
        os.path.join(TASK_DIR, '**', '*' + cve + '*', 'artifacts', '**', '*.pcap'),
        os.path.join(ARCHIVE_DIR, '**', cve + '*.pcap'),
    ]
    hits = []
    for p in pats:
        hits += glob.glob(p, recursive=True)
    hits = [h for h in hits if os.path.getsize(h) > 300]
    if not hits:
        return None

    def score(p):
        pl = p.lower()
        # 生成物降级
        generated = any(k in pl for k in ('dpi_rulegen', '09-rulegen', 'pcap文件', '_archive', 'dpi_pack', 'synth', 'control-'))
        real_repro = any(k in pl for k in ('03-traffic', 'pcap正本', '02-reproduce', '04-exploit'))
        proc = '过程' in p
        return (
            0 if (real_repro and not generated) else (1 if not generated else 2),
            1 if proc else 0,
            0 if 'attack' in os.path.basename(pl) else 1,
            -os.path.getsize(p),
        )

    hits.sort(key=score)
    return hits[0]


def pcap_source(path):
    """标注素材来源：真实复现 / 生成物"""
    if not path:
        return ''
    pl = path.lower()
    if any(k in pl for k in ('dpi_rulegen', '09-rulegen', 'pcap文件', '_archive', 'dpi_pack', 'synth')):
        return 'generated'
    if any(k in pl for k in ('03-traffic', 'pcap正本', '02-reproduce', '04-exploit')):
        return 'real-reproduce'
    return 'task-artifact'


def pcap_ok(path):
    try:
        data = open(path, 'rb').read(4 << 20)
    except Exception:
        return False
    return bool(re.search(rb'(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS) \S+ HTTP/1\.[01]', data))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--url', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--sheet-name', default='')
    ap.add_argument('--sheet-id', default='')
    ap.add_argument('--range', default='A1:Z300')
    ap.add_argument('--release-date', default='')
    ap.add_argument('--all-weeks', action='store_true')
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    payload = fetch_sheet(args.url, args.sheet_name, args.range, args.sheet_id, args.out)
    rows = cells_to_rows(payload)
    if not rows:
        raise RuntimeError('未解析到表格内容（raw-sheet.json 已保存）')

    header = rows[0]
    cols = norm_cols(header)
    if 'cve' not in cols:
        raise RuntimeError('表头未识别「漏洞编号」列，实际表头：' + str(header))

    monday, sunday = iso_week_range()
    want = parse_date(args.release_date) if args.release_date else None
    wk_label = str(want) if want else str(monday) + '~' + str(sunday)

    out_rows, skipped = [], []
    for r in rows[1:]:
        def cell(k):
            i = cols.get(k)
            if i is None or i >= len(r):
                return ''
            v = r[i]
            return str(v).strip() if v is not None else ''

        cve = cell('cve')
        if not cve or not re.match(r'^(CVE|AVE|CNVD|CNNVD|GHSA)-', cve, re.I):
            continue
        d = parse_date(cell('release_date'))
        if not args.all_weeks:
            if d is None:
                skipped.append((cve, '发版日期无法解析：' + repr(cell('release_date'))))
                continue
            if want:
                if d != want:
                    skipped.append((cve, '发版日期 %s ≠ %s' % (d, want)))
                    continue
            elif not (monday <= d <= sunday):
                skipped.append((cve, '发版日期 %s 不在本周 %s~%s' % (d, monday, sunday)))
                continue

        pcap = find_pcap(cve)
        src = pcap_source(pcap) if pcap else ''
        # 用户定（2026-11-25）：有复现包才复用，**合成包不算复现包** → 走造包
        ok = bool(pcap and pcap_ok(pcap) and src == 'real-reproduce')
        out_rows.append({
            'cve': cve,
            'release_date': str(d) if d else cell('release_date'),
            'name_zh': cell('name_zh'),
            'rule_text': cell('rule_text'),
            'rule_filled': bool(cell('rule_text')),
            'poc': cell('poc'),
            'poc_url': cell('poc_url'),
            'requirements': cell('requirements'),
            'ai_col': cell('ai'),
            'hasPcap': ok,
            'pcapPath': pcap if ok else '',
            'pcapSource': pcap_source(pcap) if ok else '',
            'pcapCandidate': pcap or '',
            'note': ('复用真实复现流量' if ok
                     else ('仅有合成包（不作复现包用）→ 造包，可参考 ' + os.path.basename(pcap) if pcap else '无复现素材 → 造包')),
        })

    manifest = {
        'source': args.url,
        'sheet': args.sheet_name or '(默认)',
        'range': args.range,
        'week': wk_label,
        'filteredByWeek': not args.all_weeks,
        'fetchedAt': datetime.datetime.now().isoformat(timespec='seconds'),
        'columns': cols,
        'header': [str(h) for h in header],
        'count': len(out_rows),
        'withPcap': sum(1 for r in out_rows if r['hasPcap']),
        'withRuleText': sum(1 for r in out_rows if r['rule_filled']),
        'skipped': skipped,
        'rows': out_rows,
    }
    p = os.path.join(args.out, 'batch-manifest.json')
    io.open(p, 'w', encoding='utf-8', newline='').write(json.dumps(manifest, ensure_ascii=False, indent=2))

    print('[manifest] ' + p)
    print('  发版日期过滤：%s｜命中 %d 个漏洞｜有真实复现包 %d｜规则已填 %d'
          % (wk_label, len(out_rows), manifest['withPcap'], manifest['withRuleText']))
    for r in out_rows:
        flag = '真实流量' if r['hasPcap'] else '需造包'
        print('   - %-20s %-12s %-6s 规则=%-2s AI列=%-2s 名称=%-2s' % (
            r['cve'], r['release_date'], flag,
            '有' if r['rule_filled'] else '空',
            '有' if r['ai_col'] else '空',
            '有' if r['name_zh'] else '空'))
    if skipped:
        print('  跳过 %d 行（日期不符/无法解析）：' % len(skipped))
        for cve, why in skipped[:8]:
            print('   · %s: %s' % (cve, why))
    return 0 if out_rows else 2


if __name__ == '__main__':
    sys.exit(main())
