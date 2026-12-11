#!/usr/bin/env python3
"""DPI 发版：整批生成发版文件（2026-11-25）

输入：batch-manifest.json + 勾选结果 + 每 CVE 的 rulexml（已生成或表格原有）
输出：规则文件\\<CVE>.xml、pcap文件\\<CVE>.attack.pcap、合并总表、提交说明、批次索引

规则（用户定死）：
- 未勾选根因/对抗的漏洞：**表格里已有的规则内容原样使用**，不重写
- 勾选了的漏洞：用分析后的 `<CVE>.rulexml`
- AI 列：不读不写（只在 manifest 留存）

用法：
  python dpi_build_batch.py --manifest <batch-manifest.json> --selection <selection.json> \
      --rules <规则目录> --out <本步产物目录> [--identifier-map <json>] [--append-merge]
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sys
import uuid
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
PROJECT_ROOT = _Path(__file__).resolve().parents[2]


try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

ROOT = str(PROJECT_ROOT / 'launcher' / 'scripts')
spec = importlib.util.spec_from_file_location('pack_release', os.path.join(ROOT, 'pack_release.py'))
pr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pr)   # 复用它的 build_entry / pick_identifier / RULE_DIR / MERGE


def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--manifest', required=True)
    ap.add_argument('--selection', required=True)
    ap.add_argument('--rules', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--identifier-map', default='', help='JSON: {CVE: identifier}')
    ap.add_argument('--append-merge', action='store_true')
    args = ap.parse_args()

    mf = json.load(io.open(args.manifest, encoding='utf-8'))
    sel = json.load(io.open(args.selection, encoding='utf-8'))
    sel_map = {s['cve']: s for s in sel if s.get('cve')}
    idmap = json.load(io.open(args.identifier_map, encoding='utf-8')) if args.identifier_map and os.path.exists(args.identifier_map) else {}
    os.makedirs(args.out, exist_ok=True)

    built, skipped = [], []
    for r in mf.get('rows') or []:
        cve = r['cve']
        s = sel_map.get(cve)
        analyzed = bool(s and (s.get('rootcause') or s.get('adversarial')))

        # 规则正文来源
        rule_file = os.path.join(args.rules, f'{cve}.rulexml')
        if analyzed:
            if not os.path.exists(rule_file):
                skipped.append((cve, '勾选了分析但没有 rulexml'))
                continue
            rulexml = io.open(rule_file, encoding='utf-8').read().strip()
            src = '分析后生成'
        else:
            if r.get('rule_text'):
                rulexml = str(r['rule_text']).strip()
                src = '表格原有（未勾选分析，原样使用）'
            elif os.path.exists(rule_file):
                rulexml = io.open(rule_file, encoding='utf-8').read().strip()
                src = '已有 rulexml'
            else:
                skipped.append((cve, '规则内容为空且未生成'))
                continue

        ident = idmap.get(cve) or pr.pick_identifier('')
        name_en = f'{cve} Remote Code Execution Vulnerability'
        name_zh = (s or {}).get('name_zh') or f'{cve} 相关漏洞'
        entry = pr.build_entry(cve, ident, name_en, name_zh, rulexml)
        rule_path = os.path.join(pr.RULE_DIR, f'{cve}.xml')
        os.makedirs(pr.RULE_DIR, exist_ok=True)
        io.open(rule_path, 'w', encoding='utf-8', newline='').write(pr.wrapper(entry, ident))

        pcap_out = ''
        if r.get('hasPcap') and r.get('pcapPath') and os.path.exists(r['pcapPath']):
            os.makedirs(pr.PCAP_DIR, exist_ok=True)
            pcap_out = os.path.join(pr.PCAP_DIR, f'{cve}.attack.pcap')
            shutil.copy2(r['pcapPath'], pcap_out)

        built.append({
            'cve': cve, 'identifier': ident, 'rule': rule_path, 'pcap': pcap_out,
            'source': src, 'analyzed': analyzed, 'lines': len(rulexml.splitlines()),
            'sha256': sha256(rule_path),
        })
        print(f'  ✓ {cve:22} id={ident} 规则={len(rulexml.splitlines())}行 pcap={"有" if pcap_out else "无"} 来源={src}')

    for cve, why in skipped:
        print(f'  ✗ {cve:22} 跳过：{why}')

    # 合并总表
    merged = False
    if args.append_merge and os.path.exists(pr.MERGE):
        shutil.copy2(pr.MERGE, pr.MERGE.replace('.xml', f'.bak-{datetime.datetime.now():%Y%m%d-%H%M}.xml'))
        text = io.open(pr.MERGE, encoding='utf-8').read()
        added = 0
        for b in built:
            if f'<Identifier>{b["identifier"]}</Identifier>' in text:
                continue
            rule_xml = io.open(b['rule'], encoding='utf-8').read()
            m = rule_xml[rule_xml.find('<PayloadFilter2 '):rule_xml.find('</PayloadFilter2>') + len('</PayloadFilter2>')]
            if not m:
                continue
            text = text.replace('  </PayloadFilter2s>', m + '\n  </PayloadFilter2s>')
            added += 1
        io.open(pr.MERGE, 'w', encoding='utf-8', newline='').write(text)
        merged = True
        print(f'  [merge] 合并总表追加 {added} 条（已备份）')

    # 提交说明 + 批次索引
    now = datetime.datetime.now()
    md = [f'# DPI 发版批次提交说明 · {now:%Y-%m-%d %H:%M}', '',
          f'- 来源表：{mf.get("source", "")}',
          f'- 本批漏洞：**{len(built)} 条**（跳过 {len(skipped)} 条）',
          f'- 复用真实流量：{sum(1 for b in built if b["pcap"])} 条；合并总表：{"是" if merged else "否"}', '',
          '| CVE | Identifier | 规则行数 | pcap | 规则来源 |', '|---|---|---|---|---|']
    for b in built:
        md.append(f'| {b["cve"]} | {b["identifier"]} | {b["lines"]} | {"有" if b["pcap"] else "—"} | {b["source"]} |')
    if skipped:
        md += ['', '## 未完成', ''] + [f'- {c}：{w}' for c, w in skipped]
    md += ['', '## 校验', '', '| CVE | 规则 SHA256 |', '|---|---|']
    for b in built:
        md.append(f'| {b["cve"]} | `{b["sha256"]}` |')
    note = os.path.join(args.out, f'提交说明-{now:%Y%m%d}.md')
    io.open(note, 'w', encoding='utf-8', newline='').write('\n'.join(md) + '\n')

    idx = {'builtAt': now.isoformat(timespec='seconds'), 'built': built, 'skipped': skipped, 'merged': merged, 'note': note}
    io.open(os.path.join(args.out, 'batch-built.json'), 'w', encoding='utf-8').write(json.dumps(idx, ensure_ascii=False, indent=2))
    print(f'\n[done] 生成 {len(built)} 条；说明：{note}')
    return 0 if built else 2


if __name__ == '__main__':
    sys.exit(main())
