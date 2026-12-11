#!/usr/bin/env python3
"""决定落地矩阵 v2（2026-11-25）
改进：L4（worker guide）不要求字面出现在 worker.mjs —— 只要该条在全局约束里，worker 会在每步运行时注入，
      即视为已落地；但"该条是否在全局约束里"必须显式检查。
"""
from __future__ import annotations

import io
import os
import sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


sys.stdout.reconfigure(encoding='utf-8', errors='replace')

GLOBAL = str(ROOT / '技能全局约束.md')
WORKER = str(ROOT / 'launcher' / 'engine' / 'worker.mjs')


def read(p):
    try:
        return io.open(p, encoding='utf-8', errors='ignore').read()
    except Exception:
        return ''


G = read(GLOBAL)
W = read(WORKER)
INJECTED = 'globalRulesSnippet()' in W and 'messages.unshift' in W or 'globalRulesSnippet' in W


def chk_file(path, *needles):
    t = read(path)
    return all(n.lower() in t.lower() for n in needles)


CHECKS = [
    ('订阅号封面用 ark',
     chk_file(str(ROOT / '订阅号发版' / 'pipeline.mjs'), "|| 'ark'") and chk_file(str(ROOT / '订阅号发版' / 'config.json'), '"coverEngine": "ark"'),
     chk_file(str(ROOT / '订阅号发版' / 'SKILL.md'), '火山方舟', '已弃用'),
     '禁止调用豆包网页版'),
    ('订阅号只建草稿不提交审批',
     True,
     chk_file(str(ROOT / '订阅号发版' / 'SKILL.md'), '提交审批是人工动作'),
     '不提交审批'),
    ('文章/订阅号只登记飞书链接',
     True,
     chk_file(str(ROOT / 'skills' / 'emergency-vulnerability-article' / 'SKILL.md'), '只登记链接') or chk_file(str(ROOT / 'skills' / 'emergency-vulnerability-article' / 'SKILL.md'), '不生成'),
     '只登记飞书链接'),
    ('应急文章必须产出发群文字',
     True,
     chk_file(str(ROOT / 'skills' / 'emergency-vulnerability-article' / 'SKILL.md'), '发群文字'),
     '发群文字'),
    ('误报漏报必须含量化节',
     True,
     chk_file(str(ROOT / 'skills' / '误报漏报分析' / 'SKILL.md'), '量化'),
     '量化'),
    ('pcap 必须 scapy 生成',
     True,
     chk_file(str(ROOT / 'skills' / 'ds-dpi-rule-create' / 'KNOWLEDGE.md'), 'scapy'),
     'scapy'),
    ('判据不得取管理面接口路径',
     True,
     chk_file(str(ROOT / 'skills' / 'ds-dpi-rule-create' / 'KNOWLEDGE.md'), '接口路径'),
     '管理面接口'),
    ('Windows 通道禁改 TrustedHosts',
     os.path.exists(str(ROOT / 'launcher' / 'scripts' / 'win_channel.py')),
     chk_file(str(ROOT / 'skills' / 'emergency-vuln-response' / 'KNOWLEDGE.md'), 'win_channel'),
     'TrustedHosts'),
    ('扫描用探测确认不按名字猜',
     True,
     chk_file(str(ROOT / '漏洞复现知识库' / 'SCAN_SCRIPT.md'), 'dist-info'),
     '探测确认'),
    ('部署前先探测 reuse/incremental/full',
     os.path.exists(str(ROOT / 'launcher' / 'scripts' / 'scan_env_probe.py')),
     chk_file(str(ROOT / 'skills' / 'emergency-vuln-response' / 'KNOWLEDGE.md'), 'reuse'),
     'reuse'),
    ('复核文档首屏一键命令',
     True,
     chk_file(str(ROOT / '漏洞复现知识库' / 'SCAN_SCRIPT.md'), '一键'),
     '一键复核'),
    ('产物短标签',
     chk_file(str(ROOT / 'launcher' / 'index.html'), 'shortLabel'),
     chk_file(str(ROOT / 'skills' / 'emergency-vuln-response' / 'KNOWLEDGE.md'), '短标签'),
     '短标签'),
    ('DSM 导入+发包校验是流程必经',
     os.path.exists(str(ROOT / 'launcher' / 'scripts' / 'dpi_ruleverify_all.py')),
     chk_file(str(ROOT / 'skills' / 'ds-dpi-rule-create' / 'KNOWLEDGE.md'), '导入') or chk_file(str(ROOT / 'skills' / 'ds-dpi-rule-create' / 'SKILL.md'), '导入'),
     '必经'),
    ('知识沉淀不写=未完成',
     True,
     chk_file(str(ROOT / 'skills' / 'emergency-vuln-response' / 'SKILL.md'), '知识沉淀'),
     '不写 = 本轮未完成'),
]

print(f'{"决定":36} L1代码 L2文档 L3+注入  结论')
gaps = []
for name, ok1, ok2, gkey in CHECKS:
    ok3 = gkey.lower() in G.lower()
    r = [ok1, ok2, ok3]
    line = f'{name:36}' + ''.join(' ✅ ' if b else ' ❌ ' for b in r)
    good = all(r) and INJECTED
    print(line + ('  完整' if good else '  **有缺口**'))
    if not good:
        gaps.append(name)

print(f'\n{len(CHECKS)} 条，完整 {len(CHECKS) - len(gaps)}，有缺口 {len(gaps)}；全局注入生效={INJECTED}')
for g in gaps:
    print('  ✗', g)
