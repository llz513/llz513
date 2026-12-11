#!/usr/bin/env python3
"""把本地图片插到飞书文档的指定位置（2026-11-25 落地）

背景：lark-cli 的 `docs +media-insert` 只能追加到文末，今天两次都靠人工
`block_move_after` 搬图、还会重复插。本工具封装成幂等的一步：

  python lark_insert_image_at.py --doc <docx_id> --file <png> --caption "图注" --after-text "复现截图如下" [--dedupe]

流程：查重（caption 已存在则跳过）→ media-insert 到文末 → 取 block_id →
找目标段落（含 --after-text）→ block_move_after 移动 → 完成；若目标段落是占位符【IMG_xxx】则一并删除。
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
import os
ROOT = _Path(__file__).resolve().parents[2]


NODE = os.path.expandvars(r'%APPDATA%\npm\node_modules\@larksuite\cli\scripts\run.js')


def cli(*args: str) -> dict:
    p = subprocess.run(['node', NODE] + list(args), capture_output=True, text=True,
                       encoding='utf-8', errors='replace')
    try:
        return json.loads(p.stdout)
    except Exception:
        return {'ok': False, 'raw': (p.stdout or p.stderr)[:300]}


def doc_xml(doc: str) -> str:
    d = cli('docs', '+fetch', '--doc', doc, '--doc-format', 'xml', '--detail', 'with-ids')
    return ((d.get('data') or {}).get('document') or {}).get('content', '')


def doc_md(doc: str) -> str:
    d = cli('docs', '+fetch', '--doc', doc, '--doc-format', 'markdown')
    return ((d.get('data') or {}).get('document') or {}).get('content', '')


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--doc', required=True)
    ap.add_argument('--file', required=True)
    ap.add_argument('--caption', default='')
    ap.add_argument('--after-text', default='', help='图片要跟在这个文本段落之后')
    ap.add_argument('--after-block', default='', help='直接给目标段落 block id')
    ap.add_argument('--dedupe', action='store_true', help='caption 已存在则跳过')
    ap.add_argument('--del-placeholder', default='', help='插完删掉该文本的占位段落，如 【IMG_REPRO】')
    args = ap.parse_args()

    md = doc_md(args.doc)
    if args.dedupe and args.caption and args.caption[:20] in md:
        print('[skip] 同 caption 图片已存在'); return 0

    r = cli('docs', '+media-insert', '--doc', args.doc, '--file', args.file,
            '--caption', args.caption, '--align', 'center')
    bid = ((r.get('data') or {}).get('block_id')) or r.get('block_id')
    if not r.get('ok') or not bid:
        print('[fail] media-insert 失败:', str(r)[:200]); return 1
    print('[insert] block_id =', bid)

    target = args.after_block
    xml = ''
    if not target:
        xml = doc_xml(args.doc)
        if args.after_text:
            for m in re.finditer(r'<p id="([^"]+)">(.*?)</p>', xml, re.S):
                if args.after_text in re.sub(r'<[^>]+>', '', m.group(2)):
                    target = m.group(1)
                    break
        if not target:
            print('[warn] 未找到 --after-text 段落，图片留在文末'); return 0

    mv = cli('docs', '+update', '--doc', args.doc, '--command', 'block_move_after',
             '--block-id', target, '--src-block-ids', bid)
    print('[move]', mv.get('ok'))

    if args.del_placeholder:
        xml = xml or doc_xml(args.doc)
        for m in re.finditer(r'<p id="([^"]+)">(.*?)</p>', xml, re.S):
            if args.del_placeholder in m.group(2):
                d = cli('docs', '+update', '--doc', args.doc, '--command', 'block_delete', '--block-id', m.group(1))
                print('[clean] 删除占位段落', d.get('ok'))
                break
    return 0


if __name__ == '__main__':
    sys.exit(main())
