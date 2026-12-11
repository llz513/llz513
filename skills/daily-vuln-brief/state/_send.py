import os
import subprocess, json, sys, io
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
CLI = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
body_file = str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'push-2026-11-23.txt')
r = subprocess.run([CLI,'im','+messages-send','--as','bot','--user-id','ou_8a43285a73773ef12f8d936febe6f569',
                    '--text','@'+body_file,'--format','json'],
                   capture_output=True, text=True, encoding='utf-8', errors='replace')
print('rc=', r.returncode)
print(r.stdout[:2000])
print(r.stderr[:300])
