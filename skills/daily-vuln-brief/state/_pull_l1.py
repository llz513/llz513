import os
import subprocess, json
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]


params = '{"container_id_type":"chat","container_id":"oc_650e5412e4cda33d972cc8241a3f6b8b","sort_type":"ByCreateTimeDesc","page_size":"50"}'
CLI = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
r = subprocess.run([CLI,'api','GET','/open-apis/im/v1/messages','--params',params,'--format','json'],
                   capture_output=True, text=True, encoding='utf-8', errors='replace')
open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-messages.json'),'w',encoding='utf-8').write(r.stdout)
print('rc=', r.returncode, 'len=', len(r.stdout))
print('stderr:', r.stderr[:300])
