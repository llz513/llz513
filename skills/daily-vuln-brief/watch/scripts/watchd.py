#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""24 小时守护进程 watchd（2026-11-26）

职责：不依赖对话会话，常驻后台按固定节奏推进整条自动链路，并保证卡片必达。
一轮 = collect（群消息+KEV）→ judge（并发/限流）→ flush（发件箱投递）

稳定性设计：
- 单实例锁（PID 文件 + 进程存活校验），重复启动直接退出
- 心跳文件 `watchd-heartbeat.json`（每轮写 ts/计数/错误），供健康检查与看板读取
- 每轮 try/except，任何异常只记日志不退出循环
- 日志按天轮转（logs/watchd-YYYYMMDD.log）
- 发件箱 flush 每轮都跑，失败指数退避、超阈值进死信
- 支持 --once（跑一轮退出，供计划任务保活模式使用）

用法：
  pythonw watchd.py            # 常驻
  python watchd.py --once      # 单轮（计划任务每 5 分钟调一次）
"""
from __future__ import annotations

import io
import json
import os
import sys
import time
import traceback
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[4]


try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

STATE = str(ROOT / 'skills' / 'daily-vuln-brief' / 'watch' / 'state')
LOGDIR = str(ROOT / 'skills' / 'daily-vuln-brief' / 'watch' / 'logs')
PID = os.path.join(STATE, 'watchd.pid')
HB = os.path.join(STATE, 'watchd-heartbeat.json')
INTERVAL = 300          # 5 分钟一轮
JUDGE_LIMIT = 5         # 每轮最多研判 3 条

os.makedirs(LOGDIR, exist_ok=True)


def log(msg):
    line = '[%s] %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg)
    fn = os.path.join(LOGDIR, 'watchd-%s.log' % time.strftime('%Y%m%d'))
    try:
        with io.open(fn, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
    except Exception:
        pass
    print(line)


def pid_alive(pid):
    try:
        import subprocess
        _nw = {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)} if os.name == 'nt' else {}
        out = subprocess.run(['tasklist', '/FI', 'PID eq %d' % int(pid)], capture_output=True,
                             text=True, encoding='utf-8', errors='replace', timeout=15, **_nw)
        return str(pid) in (out.stdout or '')
    except Exception:
        return False


def acquire_lock():
    if os.path.exists(PID):
        try:
            old = int(io.open(PID, encoding='utf-8').read().strip())
        except Exception:
            old = 0
        if old and old != os.getpid() and pid_alive(old):
            log('已有实例在跑（pid=%d），本进程退出' % old)
            return False
    io.open(PID, 'w', encoding='utf-8', newline='').write(str(os.getpid()))
    return True


def release_lock():
    try:
        if os.path.exists(PID):
            cur = io.open(PID, encoding='utf-8').read().strip()
            if cur == str(os.getpid()):
                os.remove(PID)
    except Exception:
        pass


def heartbeat(**kw):
    try:
        cur = {}
        if os.path.exists(HB):
            cur = json.load(io.open(HB, encoding='utf-8'))
        cur.update(kw)
        cur['ts'] = int(time.time())
        cur['ts_h'] = time.strftime('%Y-%m-%d %H:%M:%S')
        cur['pid'] = os.getpid()
        io.open(HB, 'w', encoding='utf-8', newline='').write(json.dumps(cur, ensure_ascii=False, indent=1))
    except Exception:
        pass


def one_round():
    import pipeline as P
    import autopilot as A
    import outbox as O

    r = {'round_ts': int(time.time())}
    # 1) 采集（群消息 + KEV）
    try:
        P.collect()
    except Exception as e:
        log('collect 失败: %s' % e)
        r['collect_err'] = str(e)[:200]
    # 2) 研判（限流）
    try:
        n = A.judge_pending(limit=JUDGE_LIMIT)
        r['judged'] = n
    except Exception as e:
        log('judge 失败: %s' % e)
        r['judge_err'] = str(e)[:200]
    # 3) 发件箱投递（保证卡片必达）
    try:
        sent, pending, dead = O.flush()
        r.update({'card_sent': sent, 'card_pending': pending, 'card_dead': dead})
        if sent or dead:
            log('发件箱：sent=%d pending=%d dead=%d' % (sent, pending, dead))
    except Exception as e:
        log('flush 失败: %s' % e)
        r['flush_err'] = str(e)[:200]
    # 4) sync（兼容旧游标路径；卡片已由 outbox 保证）
    try:
        P.sync()
    except Exception as e:
        r['sync_err'] = str(e)[:200]
    heartbeat(**r)
    log('一轮完成: %s' % json.dumps(r, ensure_ascii=False))
    return r


def main():
    once = '--once' in sys.argv
    if not acquire_lock():
        return 0
    if once:
        try:
            one_round()
        except Exception:
            log('单轮异常:\n' + traceback.format_exc())
        finally:
            release_lock()
        return 0
    log('watchd 启动 pid=%d 间隔=%ds' % (os.getpid(), INTERVAL))
    try:
        while True:
            try:
                one_round()
            except Exception:
                log('轮次异常:\n' + traceback.format_exc())
            time.sleep(INTERVAL)
    except KeyboardInterrupt:
        log('收到中断，退出')
    finally:
        release_lock()
    return 0


if __name__ == '__main__':
    sys.exit(main())
