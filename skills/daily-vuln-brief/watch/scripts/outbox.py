#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P0 发卡发件箱（outbox）—— 稳定投递的核心（2026-11-26）

设计目标：卡片一经产生就必须送达，不依赖 sync 批量、不怕 lark-cli 偶发失败。
- append-only `outbox.jsonl`：每条待发卡片一行（含 id/cve/card/status）
- 独立 `flush()`：逐条发送 → 成功写 ack → 失败计数并在下次重试（指数退避）
- 死信：连续失败超过阈值 → 转移到 `dead-letter.jsonl` 并可在健康检查里暴露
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


try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

STATE = str(ROOT / 'skills' / 'daily-vuln-brief' / 'watch' / 'state')
OUTBOX = os.path.join(STATE, 'outbox.jsonl')
ACK = os.path.join(STATE, 'outbox-ack.json')
DEAD = os.path.join(STATE, 'dead-letter.jsonl')

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pipeline as P  # noqa: E402


def _load_ack():
    if os.path.exists(ACK):
        try:
            return json.load(io.open(ACK, encoding='utf-8'))
        except Exception:
            return {}
    return {}


def _save_ack(a):
    io.open(ACK, 'w', encoding='utf-8', newline='').write(json.dumps(a, ensure_ascii=False, indent=1))


def _recent_sent(cve, hours=24):
    """同一 CVE 在窗口内已送达过就不再重发（防并发重复告警）"""
    try:
        ack = _load_ack()
        if not os.path.exists(OUTBOX):
            return False
        cutoff = int(time.time()) - hours * 3600
        for line in io.open(OUTBOX, encoding='utf-8'):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get('cve') != cve:
                continue
            st = (ack.get(r.get('id')) or {})
            if st.get('state') == 'sent' and int(st.get('at', 0)) >= cutoff:
                return True
    except Exception:
        pass
    return False


def enqueue(cve, card, kind='p0'):
    if _recent_sent(cve):
        return 'skip:already-sent'

    rid = '%s:%s:%d' % (kind, cve, int(time.time() * 1000))
    rec = {'id': rid, 'kind': kind, 'cve': cve, 'card': card, 'created': int(time.time())}
    with io.open(OUTBOX, 'a', encoding='utf-8') as f:
        f.write(json.dumps(rec, ensure_ascii=False) + '\n')
    return rid


def _send_card(card):
    cf = os.path.join(STATE, '_p0_card_send.json')
    io.open(cf, 'w', encoding='utf-8', newline='').write(json.dumps(card, ensure_ascii=False))
    uid = P.CFG['notify_user']['id']
    r = P.lark('im', '+messages-send', '--user-id', uid, '--msg-type', 'interactive',
               '--content', '@' + cf)
    if not r.get('ok'):
        r = P.lark('im', '+messages-send', '--user-id', uid, '--as', 'bot',
                   '--msg-type', 'interactive', '--content', '@' + cf)
    return bool(r.get('ok')), json.dumps(r.get('error') or {}, ensure_ascii=False)[:200]


def flush(max_try=3, backoff=60):
    """发送所有未 ack 的卡片；返回 (sent, pending, dead)"""
    if not os.path.exists(OUTBOX):
        return (0, 0, 0)
    ack = _load_ack()
    sent = 0
    pending = 0
    dead = 0
    lines = [l for l in io.open(OUTBOX, encoding='utf-8').read().splitlines() if l.strip()]
    for line in lines:
        try:
            rec = json.loads(line)
        except Exception:
            continue
        rid = rec.get('id')
        st = ack.get(rid) or {}
        if st.get('state') == 'sent':
            continue
        tries = int(st.get('tries', 0))
        last = int(st.get('last_try', 0))
        # 指数退避
        if tries and time.time() - last < backoff * (2 ** min(tries - 1, 4)):
            pending += 1
            continue
        ok, err = _send_card(rec['card'])
        if ok:
            ack[rid] = {'state': 'sent', 'at': int(time.time()), 'tries': tries + 1}
            sent += 1
        else:
            tries += 1
            ack[rid] = {'state': 'failed', 'tries': tries, 'last_try': int(time.time()), 'err': err}
            if tries >= max_try:
                with io.open(DEAD, 'a', encoding='utf-8') as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + '\n')
                ack[rid] = {'state': 'dead', 'tries': tries, 'err': err}
                dead += 1
            else:
                pending += 1
    _save_ack(ack)
    return (sent, pending, dead)


def stats():
    if not os.path.exists(OUTBOX):
        return {'total': 0, 'sent': 0, 'failed': 0, 'dead': 0}
    ack = _load_ack()
    recs = [json.loads(l) for l in io.open(OUTBOX, encoding='utf-8').read().splitlines() if l.strip()]
    c = {'total': len(recs), 'sent': 0, 'failed': 0, 'dead': 0}
    for r in recs:
        s = (ack.get(r.get('id')) or {}).get('state')
        if s == 'sent':
            c['sent'] += 1
        elif s == 'dead':
            c['dead'] += 1
        else:
            c['failed'] += 1
    return c


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'flush'
    if cmd == 'flush':
        print('flush:', flush())
    else:
        print('stats:', stats())
