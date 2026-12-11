#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P0 自动起飞自动驾驶（2026-11-26）

链路：KEV/情报增量 → 逐条建「单编号研判」任务 → 轮询结果 → 写 results.jsonl
      → 复用 pipeline.sync()：P0 且可增补 → 自动建应急任务（DPI+扫描双路）+ 红卡私聊王蓉

用法：
  python autopilot.py tick            # 完整一轮（collect-kev → judge → sync）
  python autopilot.py collect-kev     # 只把 KEV 增量放进 pending
  python autopilot.py judge           # 只研判 pending 里的编号
  python autopilot.py test <CVE>      # 单条端到端测试（不落 pending）
"""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[4]


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

import pipeline as P  # 复用 load/save/lark/sync/start_emergency

STATE = P.STATE
LAUNCHER = 'http://127.0.0.1:18080'
NODE = __import__('shutil').which('node') or 'node'


def now_ms():
    return int(time.time() * 1000)


# ---------- KEV 增量 → pending ----------
def collect_kev(days=3):
    import urllib.request as u
    cache = os.path.join(STATE, 'kev-cache.json')
    today = time.strftime('%Y-%m-%d')
    data = None
    if os.path.exists(cache):
        try:
            c = json.load(io.open(cache, encoding='utf-8-sig'))
            if c.get('date') == today:
                data = c.get('data')
        except Exception:
            data = None
    if data is None:
        req = u.Request('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
                        headers={'User-Agent': 'mozilla/5.0'})
        with u.urlopen(req, timeout=60) as r:
            data = json.loads(r.read().decode())
        io.open(cache, 'w', encoding='utf-8', newline='').write(
            json.dumps({'date': today, 'data': data}, ensure_ascii=False))

    cutoff = time.strftime('%Y-%m-%d', time.localtime(time.time() - days * 86400))
    # seen_ids.json 是「以 CVE 为键」的字典，不是 {ids:[...]}；早期写成 .get('ids') 导致去重恒为空
    _seen_raw = P.load('seen_ids.json', {}) or {}
    seen = set(_seen_raw.keys()) if isinstance(_seen_raw, dict) else set(_seen_raw or [])
    pending = P.load('pending.json', {'msgs': [], 'max_per_run': 3})
    have = {m.get('message_id') for m in pending.get('msgs', [])}
    added = []
    for v in data.get('vulnerabilities', []):
        cve = v.get('cveID')
        if not cve or v.get('dateAdded', '') < cutoff:
            continue
        mid = 'kev:' + cve
        if cve in seen or mid in have:
            continue
        pending.setdefault('msgs', []).append({
            'message_id': mid, 'create_time': now_ms(), 'source': 'kev',
            'kev_date': v.get('dateAdded', ''),
            'text': '%s %s | %s %s | KEV %s' % (cve, v.get('vulnerabilityName', ''),
                                                v.get('vendorProject', ''), v.get('product', ''),
                                                v.get('dateAdded', '')),
            'ids': [cve],
        })
        added.append(cve)
        if len(added) >= 6:
            break
    pending['collected_at'] = now_ms()
    P.save('pending.json', pending)
    print('collect-kev: 新增待研判 %d 条 %s' % (len(added), added))
    return added


# ---------- 建研判任务 + 轮询 ----------
def create_judge_task(cve, timeout=20):
    qs = urllib.parse.urlencode({'module': 'judge-one', 'chain': 'A', 'id': cve})
    try:
        with urllib.request.urlopen(LAUNCHER + '/start2?' + qs, timeout=timeout) as r:
            d = json.loads(r.read().decode('utf-8', 'replace'))
        return d.get('id') or d.get('taskId')
    except Exception as e:
        print('  建研判任务失败 %s: %s' % (cve, str(e)[:120]))
        return None


def task_dir(tid):
    for root in (str(ROOT / '任务' / '单编号研判（自动）'), str(ROOT / '任务')):
        if not os.path.isdir(root):
            continue
        for d in os.listdir(root):
            if os.path.basename(d).startswith(tid.split('/')[-1][:24]) or d == tid.split('/')[-1]:
                return os.path.join(root, d)
    # 兜底：按 CVE 前缀找
    return None


def find_task_by_cve(cve):
    root = str(ROOT / '任务')
    try:
        mods = os.listdir(root)
    except Exception:
        return None
    for mod in mods:
        mp = os.path.join(root, mod)
        if not os.path.isdir(mp) or mod.startswith('System'):
            continue
        try:
            subs = os.listdir(mp)
        except Exception:
            continue
        for d in subs:
            if d.startswith(cve):
                return os.path.join(mp, d)
    return None


def read_verdict(tdir):
    if not tdir:
        return None
    # 1) verdict.json（judge1 步骤约定产物）
    for sub in os.listdir(tdir):
        if sub.startswith('artifacts'):
            for d in os.listdir(os.path.join(tdir, sub)):
                vp = os.path.join(tdir, sub, d, 'verdict.json')
                if os.path.exists(vp):
                    try:
                        return json.load(io.open(vp, encoding='utf-8-sig'))
                    except Exception:
                        pass
    # 2) 结果文件兜底
    st = os.path.join(tdir, 'status.json')
    if os.path.exists(st):
        try:
            j = json.load(io.open(st, encoding='utf-8-sig'))
            for s in j.get('steps', []):
                if s.get('key') == 'judge1' and s.get('result'):
                    return s['result']
        except Exception:
            pass
    return None


def judge_pending(wait_sec=600, limit=5):
    """批量并发研判（2026-11-26）：
    先把最近 KEV 的 N 条全部建成「单编号研判」任务（调度器 MAX_CONCURRENT=3 并行执行），
    再统一轮询回收 verdict —— 3 条从 ~10 分钟压到 ~4 分钟。
    """
    # 并发保护：同一时刻只允许一个研判批次（daemon 与手动容易撞车）
    lock = os.path.join(STATE, 'judge.lock')
    if os.path.exists(lock):
        try:
            if time.time() - os.path.getmtime(lock) < 900:
                print('judge: 已有批次在跑（锁在 %d 秒内），本轮跳过' % int(time.time() - os.path.getmtime(lock)))
                return 0
        except Exception:
            pass
    io.open(lock, 'w', encoding='utf-8', newline='').write(str(int(time.time())))

    pending = P.load('pending.json', {'msgs': []})
    msgs = pending.get('msgs', [])
    if not msgs:
        print('judge: pending 为空')
        try: os.remove(lock)
        except Exception: pass
        return 0

    def _rank(m):
        kd = m.get('kev_date') or ''
        if not kd:
            mm = re.search(r'KEV\s+(\d{4}-\d{2}-\d{2})', m.get('text') or '')
            kd = mm.group(1) if mm else ''
        return (kd, int(m.get('create_time') or 0))

    batch = sorted(msgs, key=_rank, reverse=True)[:int(limit)]
    print('judge: 本批 %d 条（按 KEV 收录时间排序）: %s'
          % (len(batch), [(m.get('ids') or [''])[0] for m in batch]))

    # 1) 先全部建任务（并行执行，不逐条等待）
    created = []
    for m in batch:
        cve = (m.get('ids') or [None])[0]
        if not cve:
            continue
        tid = create_judge_task(cve)
        if tid:
            created.append((m, cve, tid))
            print('   已建任务 %s → %s' % (cve, tid))
    if not created:
        print('judge: 无任务建成')
        return 0

    # 2) 统一轮询（并行等待）
    deadline = time.time() + wait_sec
    finished = {}
    while time.time() < deadline and len(finished) < len(created):
        for m, cve, tid in created:
            if cve in finished:
                continue
            tdir = find_task_by_cve(cve)
            if not tdir:
                continue
            st = os.path.join(tdir, 'status.json')
            try:
                j = json.load(io.open(st, encoding='utf-8-sig'))
            except Exception:
                continue
            if j.get('status') in ('done', 'failed'):
                finished[cve] = tdir
        time.sleep(8)
    print('judge: 本轮完成 %d/%d' % (len(finished), len(created)))

    # 3) 逐条回收 verdict → results.jsonl → 发件箱
    done = 0
    for m, cve, tid in created:
        tdir = finished.get(cve) or find_task_by_cve(cve)
        v = read_verdict(tdir)
        if v:
            vpath = os.path.join(tdir, 'artifacts', '01-judge1', 'verdict.json') if tdir else ''
            v['_verdict_path'] = vpath
            rec = {'message_id': m['message_id'], 'create_time': m['create_time'],
                   'ids': [v.get('cve_id') or cve], 'result': v}
            with io.open(os.path.join(STATE, 'results.jsonl'), 'a', encoding='utf-8') as f:
                f.write(json.dumps(rec, ensure_ascii=False) + '\n')
            try:
                import outbox as _ob
                if v.get('priority') == 'P0' and (v.get('vp_addable') or v.get('scan_addable')):
                    at = P.start_emergency(v.get('cve_id') or cve, vpath)
                    card = P.p0_card(rec, None, auto_task=at)
                    rid = _ob.enqueue(v.get('cve_id') or cve, card)
                    print('    已入发件箱: %s（任务 %s）' % (rid, at[0]))
                    _ob.flush()
            except Exception as _e:
                print('    入发件箱失败: %s' % str(_e)[:120])
            done += 1
            print('    → %s / %s / 补丁:%s / 扫描:%s'
                  % (v.get('cve_id') or cve, v.get('priority'), v.get('vp_addable'), v.get('scan_addable')))
        else:
            print('    → %s 未取到 verdict（任务目录 %s）' % (cve, tdir or '未找到'))
        # 记入去重基线，避免 collect_kev 再次捞回
        try:
            seen = P.load('seen_ids.json', {})
            cve_id = v.get('cve_id') or cve if v else cve
            if cve_id and cve_id not in seen:
                seen[cve_id] = {'first': time.strftime('%Y-%m-%d'), 'hits': 1, 'note': 'judged'}
                P.save('seen_ids.json', seen)
        except Exception:
            pass
        if m in pending['msgs']:
            pending['msgs'].remove(m)
        P.save('pending.json', pending)
    print('judge: 完成 %d 条' % done)
    try:
        os.remove(lock)
    except Exception:
        pass
    return done


def tick():
    collect_kev()
    judge_pending()
    P.sync()


def test_one(cve):
    print('=== 单条端到端测试：%s ===' % cve)
    tid = create_judge_task(cve)
    print('研判任务:', tid)
    t0 = time.time()
    tdir = None
    while time.time() - t0 < 420:
        time.sleep(12)
        tdir = find_task_by_cve(cve)
        if tdir:
            st = os.path.join(tdir, 'status.json')
            if os.path.exists(st):
                try:
                    j = json.load(io.open(st, encoding='utf-8-sig'))
                    print('  状态:', j.get('status'))
                    if j.get('status') in ('done', 'failed'):
                        break
                except Exception:
                    pass
    v = read_verdict(tdir)
    print('verdict:', json.dumps(v, ensure_ascii=False)[:600] if v else '未产出')
    return v


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'tick'
    if cmd == 'collect-kev':
        collect_kev()
    elif cmd == 'judge':
        judge_pending(limit=int(sys.argv[2]) if len(sys.argv) > 2 else 5)
    elif cmd == 'test' and len(sys.argv) > 2:
        test_one(sys.argv[2])
    else:
        tick()
