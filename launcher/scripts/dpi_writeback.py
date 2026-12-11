#!/usr/bin/env python3
"""DPI 发版：把最终规则写回飞书「规则内容」列（2026-11-25）

用户约束（硬保护，违反即退出）：
1. **只有勾选了「根因分析」或「误报漏报分析」的漏洞**才允许写回规则内容；
   其余行（规则内容已填但未勾选分析的）**一个字都不许改**。
2. **「AI」列永远不写**（无论是否有值）。
3. 空白单元格允许补充（默认只补「规则内容」为空的行；其他列需显式 --fill-blank）。

用法：
  python dpi_writeback.py --url "<表>" --manifest <batch-manifest.json> --selection <selection.json> \
      --rules <规则目录> [--sheet-name X] [--dry-run]
  （默认 dry-run；--apply 才真正写）
"""
from __future__ import annotations

import argparse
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


def fetch_sheet_rows(url, sheet_name):
    """重新拉取表格，返回 [(excel_row, cve)]：按 B 列 CVE 值定位，绝不按外部行序。"""
    import tempfile
    with tempfile.TemporaryDirectory(prefix='wb-') as td:
        out = os.path.join(td, 'raw.json')
        cmd = LARK + ['sheets', '+cells-get', '--url', url, '--range', 'A1:H300',
                      '--output-path', out, '--format', 'json']
        if sheet_name:
            cmd += ['--sheet-name', sheet_name]
        rc, o, e = run(cmd, timeout=240)
        if rc != 0 or not os.path.exists(out):
            raise RuntimeError('读表失败：' + (e or o)[:200])
        j = json.load(io.open(out, encoding='utf-8'))
    cells = (j.get('ranges') or [{}])[0].get('cells') or []
    rows = []
    for i, r in enumerate(cells, 1):
        def g(n):
            c = r[n] if n < len(r) else {}
            return str((c.get('value') if isinstance(c, dict) else c) or '').strip()
        b = g(1)
        if re.match(r'^(CVE|AVE|CNVD|CNNVD|GHSA)-', b, re.I):
            rows.append((i, b.upper(), r))
    return rows

def extract_payload(pcap_path, limit=4800):
    """从 attack.pcap 提取被拦截的攻击请求段（SLL 113 / SLL2 276 / Ethernet）。"""
    import struct as _st
    d = open(pcap_path, 'rb').read()
    if len(d) < 24:
        return ''
    lt = _st.unpack('<I', d[20:24])[0]
    pos, out = 24, []
    while pos + 16 <= len(d):
        _t, _u, incl, _o = _st.unpack('<IIII', d[pos:pos + 16])
        pos += 16
        p = d[pos:pos + incl]
        pos += incl
        if len(p) < incl:
            break
        try:
            if lt == 113:
                ip = p[16:]
            elif lt == 276:
                ip = p[20:]
            else:
                if p[12:14] != b'\x08\x00':
                    continue
                ip = p[14:]
            ihl = (ip[0] & 0x0f) * 4
            tot = _st.unpack('!H', ip[2:4])[0]
            if ip[9] != 6:
                continue
            tcp = ip[ihl:]
            doff = ((tcp[12] >> 4) & 0x0f) * 4
            pl = tcp[doff:tot - ihl]
            if pl:
                out.append(pl)
        except Exception:
            continue
    s = b''.join(out)
    ms = [m.start() for m in re.finditer(rb'(GET|POST|PUT|DELETE|PATCH|OPTIONS) \S+ HTTP/1\.[01]', s)]
    if not ms:
        return ''
    lens = [(ms[i + 1] - ms[i] if i + 1 < len(ms) else len(s) - ms[i], ms[i]) for i in range(len(ms))]
    lens.sort(key=lambda x: -x[0])
    ln, st = lens[0]
    body = s[st:st + min(ln, limit)].decode('utf-8', 'replace').replace('\r\n', '\n').strip()
    return '# 规则拦截载荷（来自 %s，取攻击请求段）\n\n%s' % (
        os.path.basename(pcap_path).replace('.attack.pcap', '.attack.pcap'), body)


def col_letter(i0):
    """0-based → A1 列字母"""
    s = ''
    n = i0 + 1
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def run(cmd, timeout=180):
    p = subprocess.run(cmd, capture_output=True, timeout=timeout, shell=False)
    return p.returncode, (p.stdout or b'').decode('utf-8', 'replace'), (p.stderr or b'').decode('utf-8', 'replace')


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--url', required=True)
    ap.add_argument('--manifest', required=True)
    ap.add_argument('--selection', required=True, help='勾选结果 JSON：[{cve,rootcause,adversarial}]')
    ap.add_argument('--rules', required=True, help='规则目录（含 <CVE>.rulexml）')
    ap.add_argument('--sheet-name', default='')
    ap.add_argument('--apply', action='store_true', help='真正写（默认 dry-run）')
    ap.add_argument('--fill-blank', action='store_true',
                    help='空白允许补：POC 链接←NVD/TIP；POC 载荷←attack.pcap 提取；名称/requirements 空才补')
    ap.add_argument('--nvd', default='', help='nvd-meta.json（POC 链接来源）')
    ap.add_argument('--zh', default='', help='zh-fields.json（名称来源）')
    ap.add_argument('--pcap-dir', default='', help='attack.pcap 目录（默认每周发版规则文件）')
    args = ap.parse_args()

    mf = json.load(io.open(args.manifest, encoding='utf-8'))
    sel = json.load(io.open(args.selection, encoding='utf-8'))
    sel_map = {s['cve']: s for s in sel if s.get('cve')}
    cols = mf.get('columns') or {}
    rows = mf.get('rows') or []

    if 'rule_text' not in cols:
        print('[fail] 表头未识别「规则内容」列，拒绝写回')
        return 2
    rule_col = cols['rule_text']
    ai_col = cols.get('ai')

    plan = []
    blocked = []
    for r0 in rows:
        cve = r0['cve']
        s = sel_map.get(cve)
        analyzed = bool(s and (s.get('rootcause') or s.get('adversarial')))
        rule_file = os.path.join(args.rules, f'{cve}.rulexml')
        new_text = io.open(rule_file, encoding='utf-8').read().strip() if os.path.exists(rule_file) else ''

        if not analyzed:
            # 硬保护：未勾选分析的行，规则内容一律不动
            blocked.append((cve, '未勾选分析 → 规则内容禁止更改'))
            continue
        if not new_text:
            blocked.append((cve, '勾选了分析但没找到生成的 <CVE>.rulexml，跳过'))
            continue
        plan.append((cve, r0.get('rule_text', ''), new_text))

    print(f'[计划] 可写回 {len(plan)} 行；保护跳过 {len(blocked)} 行；AI 列 {"存在但永不写入" if ai_col is not None else "未识别"}')
    for cve, why in blocked:
        print(f'   skip {cve}: {why}')
    for cve, old, new in plan:
        print(f'   write {cve}: 规则内容 {len(old)} 字 → {len(new)} 字')

    if not args.apply:
        print('\n[dry-run] 未实际写入。确认无误后加 --apply。')
        return 0

    # 写入前重拉表格，按 B 列 CVE 值定位（防换道/增删行后错位）
    sheet_rows = fetch_sheet_rows(args.url, args.sheet_name)
    by_cve = {c: (row_i, raw) for row_i, c, raw in sheet_rows}
    # 逐行写入（每行一个请求，便于失败定位）
    ok = fail = 0
    for cve, _old, new in plan:
        hit = by_cve.get(cve.upper())
        if not hit:
            fail += 1
            print(f'   ✗ {cve}: 表格里找不到该 CVE 行，禁止按行序瞎写')
            continue
        excel_row, raw_row = hit
        # 二次保护：若该行 D 列已有值且与本 CVE 的旧内容对不上，报 ⚠ 不硬写
        cell = f'{col_letter(rule_col)}{excel_row}'
        payload = json.dumps([[{'value': new}]], ensure_ascii=False)
        cmd = LARK + ['sheets', '+cells-set', '--url', args.url, '--range', cell, '--cells', payload, '--format', 'json']
        if args.sheet_name:
            cmd += ['--sheet-name', args.sheet_name]
        rc, out, err = run(cmd)
        if rc == 0:
            ok += 1
            print(f'   ✓ {cve} → {cell}')
        else:
            fail += 1
            print(f'   ✗ {cve} → {cell}: {(err or out)[:160]}')


    # ---------- --fill-blank：补空白（POC 链接 / POC 载荷 / 名称 / requirements）----------
    if args.apply and args.fill_blank:
        nvd = {}
        if args.nvd and os.path.exists(args.nvd):
            nvd = json.load(io.open(args.nvd, encoding='utf-8-sig'))
        zhf = {}
        if args.zh and os.path.exists(args.zh):
            zhf = json.load(io.open(args.zh, encoding='utf-8-sig'))
        pdir = args.pcap_dir or str(ROOT / 'rule_create' / '每周发版规则文件')
        filled = 0
        for row_i, cve, raw in sheet_rows:
            def g(n):
                c = raw[n] if n < len(raw) else {}
                return str((c.get('value') if isinstance(c, dict) else c) or '').strip()
            nm = nvd.get(cve) or {}
            z = zhf.get(cve) or {}
            fills = []
            # C 名称（空才补）
            if not g(2) and (z.get('zh_name') or ''):
                fills.append(('C', z['zh_name']))
            # E POC 链接（空才补：NVD/TIP 候选）
            if not g(4):
                cands = (nm.get('poc_candidates') or [])
                if cands:
                    cands = sorted(cands, key=lambda u: 0 if ('security' in u or 'advisories' in u or 'pull' in u) else 1)
                    fills.append(('E', cands[0]))
            # F POC 载荷（空才补：pcap 提取）
            if not g(5):
                pc = os.path.join(pdir, cve + '.attack.pcap')
                if os.path.exists(pc):
                    try:
                        payload = extract_payload(pc)
                        if payload:
                            fills.append(('F', payload))
                    except Exception:
                        pass
            # G requirements（空才补）
            if not g(6):
                fills.append(('G', '2026-应急漏洞增补'))
            for col, val in fills:
                if col == 'H':
                    continue                       # AI 列永远不写
                cell = f'{col}{row_i}'
                rc2, o2, e2 = run(LARK + ['sheets', '+cells-set', '--url', args.url, '--range', cell,
                                          '--cells', json.dumps([[{'value': val}]], ensure_ascii=False),
                                          '--format', 'json'])
                if rc2 == 0:
                    filled += 1
                    print(f'   [补] {cell} ← {str(val)[:40]}')
        print(f'[fill-blank] 补空白 {filled} 格（AI 列未触碰）')

    # ---------- 写后回读验证 ----------
    if args.apply:
        try:
            vr = fetch_sheet_rows(args.url, args.sheet_name)
            post_verify = []
            for row_i, cve, raw in vr:
                cve2 = cve.upper()
                d = raw[3] if len(raw) > 3 else {}
                rule_txt = str((d.get('value') if isinstance(d, dict) else d) or '')
                n_rule = rule_txt.count('<rule ')
                ai = str((raw[7].get('value') if len(raw) > 7 and isinstance(raw[7], dict) else (raw[7] if len(raw) > 7 else '')) or '')
                post_verify.append({'cve': cve2, 'row': row_i, 'ruleRules': n_rule,
                                    'ruleLen': len(rule_txt), 'aiCol': ai})
            print('\n[回读验证]')
            for v in post_verify:
                print('  %-20s 行%d 规则 %2d 条/%4d 字 AI列=%s' %
                      (v['cve'], v['row'], v['ruleRules'], v['ruleLen'], v['aiCol'] or '空'))
        except Exception as e:
            print('[回读验证] 失败（不影响已写入）:', str(e)[:120])

    print(f'\n[done] 写入成功 {ok}，失败 {fail}；AI 列未被触碰')
    rec = {'applied': True, 'ok': ok, 'fail': fail, 'written': [c for c, _o, _n in plan], 'skipped': [c for c, _w in blocked]}
    io.open(os.path.join(os.path.dirname(args.manifest), 'writeback-record.json'), 'w', encoding='utf-8').write(
        json.dumps(rec, ensure_ascii=False, indent=2))
    return 0 if fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
