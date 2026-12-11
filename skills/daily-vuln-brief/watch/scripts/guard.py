#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""监听模式开关守卫（2026-11-26）：计划任务每 5 分钟调；开关关着就直接退出

2026-12-02 无窗化：计划任务改为 pythonw.exe 直跑本脚本（不经 cmd），
stdout/stderr 由脚本内部 tee 到 watch\\logs\\sched.log，桌面上不再弹 cmd 黑窗。
"""
from __future__ import annotations

import io
import json
import os
import sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[4]


try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = str(ROOT / 'skills' / 'daily-vuln-brief' / 'watch' / 'state')
FLAG = os.path.join(STATE, 'watchd-enabled.json')
LOG_DIR = os.path.join(os.path.dirname(HERE), 'logs')
LOG_FILE = os.path.join(LOG_DIR, 'sched.log')
sys.path.insert(0, HERE)


class _Tee(io.TextIOBase):
    """同时写原 stdout 与日志文件；pythonw 下原 stdout 为 None，只写文件。"""

    def __init__(self, stream, fp):
        self._s = stream
        self._f = fp

    def write(self, data):
        n = 0
        try:
            if self._s is not None:
                n = self._s.write(data)
        except Exception:
            pass
        try:
            self._f.write(data)
            self._f.flush()
        except Exception:
            pass
        return n or len(data)

    def flush(self):
        for obj in (self._s, self._f):
            try:
                if obj is not None:
                    obj.flush()
            except Exception:
                pass


def _install_log_tee():
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        fp = io.open(LOG_FILE, 'a', encoding='utf-8', errors='replace', buffering=1)
        sys.stdout = _Tee(sys.stdout, fp)
        sys.stderr = _Tee(sys.stderr, fp)
    except Exception:
        pass


_install_log_tee()


def read_flag():
    if not os.path.exists(FLAG):
        return {'enabled': False}
    try:
        return json.load(io.open(FLAG, encoding='utf-8'))
    except Exception:
        return {'enabled': False}


def write_flag(enabled, by='workbench'):
    import time
    rec = {'enabled': bool(enabled), 'since': int(time.time()),
           'since_h': time.strftime('%Y-%m-%d %H:%M:%S'), 'by': by}
    os.makedirs(STATE, exist_ok=True)
    io.open(FLAG, 'w', encoding='utf-8', newline='').write(json.dumps(rec, ensure_ascii=False, indent=1))
    return rec


def main():
    if not read_flag().get('enabled'):
        return 0
    import watchd
    try:
        watchd.one_round()
    except Exception as e:
        print('round error:', e)
    return 0


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] in ('on', 'off'):
        print(json.dumps(write_flag(sys.argv[1] == 'on'), ensure_ascii=False))
    else:
        sys.exit(main())
