#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""发版工作区 skill 与全局 skill 对齐同步（2026-11-26 用户定：同一 skill）

原则：全局 skill（~/.agents/skills/ds-*-release/）是唯一权威来源；
工作区 `<项目根>\发版\<线>-发版\` 只保留**由本脚本生成的同步副本**（SKILL.md + references/），
数据类内容（script/ tmp/ 输入物/ 图片/ tools/ 自测产物）保持工作区本地，不动。

用法：
  python sync_skill_workspaces.py            # 全量同步
  python sync_skill_workspaces.py --check    # 只检查是否有漂移（不改文件）
"""
from __future__ import annotations

import glob
import hashlib
import io
import os
import shutil
import sys
import time
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


sys.stdout.reconfigure(encoding='utf-8', errors='replace')

GLOBAL_ROOT = os.path.expanduser('~/.agents/skills')
WORK_ROOT = str(ROOT / '发版')

LINES = [
    ('虚拟补丁', 'ds-vpatch-release-notes'),
    ('漏洞扫描', 'ds-vulnscan-release'),
    ('IOA', 'ds-ioa-release'),
    ('Webshell', 'ds-webshell-release'),
    ('系统漏洞', 'ds-sysvul-release'),
    ('容器安全', 'ds-container-vuln-release'),
]

HEADER = ('<!-- ⚠️ 本文件由 sync_skill_workspaces.py 从全局 skill 同步生成，禁止手改。\n'
          '     源：%s\n'
          '     同步时间：%s\n'
          '     源内容 MD5：%s\n'
          '     规则修订请改全局 skill 后重跑同步。-->\n\n')


def md5b(path):
    h = hashlib.md5()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def sync_file(src, dst, check=False):
    raw = io.open(src, encoding='utf-8').read()
    h = hashlib.md5(raw.encode('utf-8')).hexdigest()
    stamped = HEADER % (src, time.strftime('%Y-%m-%d %H:%M:%S'), h) + raw
    if os.path.exists(dst):
        cur = io.open(dst, encoding='utf-8', errors='replace').read()
        same = cur.split('-->\n\n', 1)[-1] == raw
        if same:
            return (True, h)
    if not check:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        io.open(dst, 'w', encoding='utf-8', newline='').write(stamped)
    return (False, h)


def main():
    check = '--check' in sys.argv
    drift = []
    for line, gname in LINES:
        gd = os.path.join(GLOBAL_ROOT, gname)
        wd = os.path.join(WORK_ROOT, line + '-发版')
        if not os.path.isdir(gd):
            print('⚠️ 全局 skill 缺失：%s' % gd)
            continue
        # SKILL.md
        src = os.path.join(gd, 'SKILL.md')
        dst = os.path.join(wd, 'SKILL.md')
        same, h = sync_file(src, dst, check)
        state = '一致' if same else ('应同步' if check else '已同步')
        print('%-8s SKILL.md  %-6s md5=%s' % (line, state, h[:10]))
        if not same:
            drift.append(line + '/SKILL.md')
        # references/
        gref = os.path.join(gd, 'references')
        wref = os.path.join(wd, 'references')
        if os.path.isdir(gref):
            for f in glob.glob(os.path.join(gref, '**', '*.md'), recursive=True):
                rel = os.path.relpath(f, gref)
                same2, h2 = sync_file(f, os.path.join(wref, rel), check)
                if not same2:
                    drift.append(line + '/references/' + rel)
            n = len(glob.glob(os.path.join(gref, '**', '*.md'), recursive=True))
            print('          references/  %d 个 md%s' % (n, '（一致）' if not any(d.startswith(line + '/references') for d in drift) else '（已同步）'))
    print()
    if check:
        print('漂移项:', len(drift))
        for d in drift[:20]:
            print('  ', d)
        return 1 if drift else 0
    print('完成。工作区 SKILL.md 与 references/ 已对齐全局（带同步头与源 MD5）。')
    return 0


if __name__ == '__main__':
    sys.exit(main())
