#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""巡检健康检查（2026-11-26）

三个指标，一眼看出链路是否活着：
- 心跳新鲜度：watchd 最近一轮时间，>30 分钟即告警
- 发件箱：待发/失败/死信数量（卡片是否卡住）
- 单轮产出：judged / card_sent

用法：
  python healthcheck.py            # 打印状态
  python healthcheck.py --alert    # 状态异常时发飞书私聊
"""
from __future__ import annotations

import io
import json
import os
import sys
import time
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[4]


sys.stdout.reconfigure(encoding='utf-8', errors='replace')
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
STATE = str(ROOT / 'skills' / 'daily-vuln-brief' / 'watch' / 'state')
HB = os.path.join(STATE, 'watchd-heartbeat.json')
STALE_SEC = 1800


def collect():
    out = {'ok': True, 'problems': []}
    # 心跳
    hb = {}
    if os.path.exists(HB):
        try:
            hb = json.load(io.open(HB, encoding='utf-8'))
        except Exception:
            hb = {}
    age = int(time.time()) - int(hb.get('ts', 0)) if hb.get('ts') else 10 ** 9
    out['heartbeat_age_sec'] = age
    out['last_round'] = hb.get('ts_h') or '—'
    out['pid'] = hb.get('pid')
    if age > STALE_SEC:
        out['ok'] = False
        out['problems'].append('心跳已 %d 分钟未更新（阈值 %d 分钟）' % (age // 60, STALE_SEC // 60))
    # pid 是否活着
    pidf = os.path.join(STATE, 'watchd.pid')
    if os.path.exists(pidf):
        try:
            cur = int(io.open(pidf, encoding='utf-8').read().strip())
            import subprocess
            _nw = {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)} if os.name == 'nt' else {}
            r = subprocess.run(['tasklist', '/FI', 'PID eq %d' % cur], capture_output=True,
                               text=True, encoding='utf-8', errors='replace', timeout=15, **_nw)
            if str(cur) not in (r.stdout or ''):
                out['problems'].append('PID 文件残留（%d 已不存在）' % cur)
        except Exception:
            pass
    # 发件箱
    try:
        import outbox
        out['outbox'] = outbox.stats()
        if out['outbox'].get('dead'):
            out['ok'] = False
            out['problems'].append('发件箱有 %d 条死信' % out['outbox']['dead'])
        if out['outbox'].get('failed', 0) > 3:
            out['ok'] = False
            out['problems'].append('发件箱积压 %d 条待发' % out['outbox']['failed'])
    except Exception as e:
        out['problems'].append('outbox 读取失败: %s' % str(e)[:80])
    # 研判与结果
    try:
        rl = os.path.join(STATE, 'results.jsonl')
        out['results'] = sum(1 for l in io.open(rl, encoding='utf-8') if l.strip()) if os.path.exists(rl) else 0
        pj = os.path.join(STATE, 'pending.json')
        out['pending'] = len(json.load(io.open(pj, encoding='utf-8')).get('msgs', [])) if os.path.exists(pj) else 0
    except Exception:
        pass
    out['last_round_stats'] = {k: hb.get(k) for k in ('judged', 'card_sent', 'card_pending', 'card_dead')}
    return out


def main():
    st = collect()
    print(json.dumps(st, ensure_ascii=False, indent=1))
    if '--alert' in sys.argv and not st['ok']:
        try:
            import pipeline as P
            txt = '⚠️ 巡检链路异常\n' + '\n'.join('· ' + p for p in st['problems'])
            f = os.path.join(STATE, 'alert.txt')
            io.open(f, 'w', encoding='utf-8', newline='').write(txt)
            P.lark('im', '+messages-send', '--user-id', P.CFG['notify_user']['id'],
                   '--text', '@' + f)
            print('已发告警')
        except Exception as e:
            print('告警发送失败:', e)
    return 0 if st['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
