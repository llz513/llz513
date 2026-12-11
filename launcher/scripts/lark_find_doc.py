#!/usr/bin/env python3
"""按关键字在飞书里找现有文档，取链接（2026-11-25）

应急文章 / 订阅号发版 两步不再生成内容，只登记飞书现有文档链接。

用法：
  python lark_find_doc.py --query CVE-2026-133968 [--doc-types docx] [--limit 5] [--json]
输出：默认人类可读；--json 输出结构化结果供 worker 直接引用
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
except Exception:
    pass

import os
_LARK_CANDS = [
    os.path.expandvars(r'%APPDATA%\\npm\\lark-cli.cmd'),
    os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd'),
]
LARK = next((c for c in _LARK_CANDS if os.path.exists(c)), 'lark-cli')


def search(query: str, doc_types: str, limit: int):
    cmd = [LARK, 'drive', '+search', '--query', query, '--doc-types', doc_types, '--page-size', str(limit)]
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=120, shell=False)
    except FileNotFoundError:
        return {'ok': False, 'err': 'lark-cli 不在 PATH'}
    out = (p.stdout or b'').decode('utf-8', errors='replace')
    try:
        return json.loads(out)
    except Exception:
        return {'ok': False, 'err': (out or (p.stderr or b'').decode('utf-8', 'replace'))[:500]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--query', required=True)
    ap.add_argument('--doc-types', default='docx')
    ap.add_argument('--limit', type=int, default=5)
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    res = search(args.query, args.doc_types, args.limit)
    if not res.get('ok'):
        print(json.dumps({'ok': False, 'err': res.get('err', '搜索失败')}, ensure_ascii=False))
        return 2

    items = []
    for r in (res.get('data') or {}).get('results') or []:
        meta = r.get('result_meta') or {}
        # Search v2 的标题在 title_highlighted（含 <h></h> 高亮标记，需清洗）
        import re as _re
        title = r.get('title_highlighted') or r.get('title') or r.get('name') or ''
        title = _re.sub(r'</?h>', '', str(title)).strip()
        items.append({
            'title': title,
            'url': meta.get('url') or '',
            'token': meta.get('token') or '',
            'updated': meta.get('update_time_iso') or '',
            'owner': meta.get('owner_name') or '',
            'type': meta.get('doc_types') or '',
            'summary': _re.sub(r'</?h>', '', str(r.get('summary_highlighted') or ''))[:160],
        })
    items = [i for i in items if i['url']]
    items.sort(key=lambda x: x['updated'], reverse=True)

    if args.json:
        print(json.dumps({'ok': True, 'query': args.query, 'count': len(items), 'items': items}, ensure_ascii=False))
    else:
        if not items:
            print(f'未找到匹配「{args.query}」的飞书文档')
        for i in items:
            print(f"- {i['title'] or '(无标题)'} | {i['url']} | 更新 {i['updated']} | {i['owner']}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
