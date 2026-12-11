import os
import subprocess, json, sys, datetime
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout.reconfigure(encoding='utf-8', errors='replace')

CMD = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
params = json.dumps({
    "container_id_type": "chat",
    "container_id": "oc_650e5412e4cda33d972cc8241a3f6b8b",
    "sort_type": "ByCreateTimeDesc",
    "page_size": "40",
}, ensure_ascii=False)

r = subprocess.run([CMD, 'api', 'GET', '/open-apis/im/v1/messages',
                    '--params', params, '--format', 'json'],
                   capture_output=True, text=True, encoding='utf-8', errors='replace')
out = r.stdout or ''
if not out.strip():
    print('NO STDOUT. stderr:', (r.stderr or '')[:600])
    sys.exit(1)
try:
    d = json.loads(out)
except Exception:
    print('RAW:', out[:800])
    sys.exit(1)

items = (d.get('data') or {}).get('items') or []
print('ok=', d.get('ok'), 'items=', len(items))
lines = []
for m in items:
    ts = int(m.get('create_time', '0')) / 1000
    t = datetime.datetime.fromtimestamp(ts).strftime('%m-%d %H:%M')
    body = (m.get('body') or {}).get('content', '')
    mt = m.get('msg_type')
    if mt == 'text':
        try:
            body = json.loads(body).get('text', body)
        except Exception:
            pass
    else:
        body = '[' + str(mt) + '] ' + body
    lines.append(f'{t} | {body[:400]}'.replace('\n', ' '))

for l in lines:
    print(l)

open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-msgs.txt'), 'w', encoding='utf-8').write('\n'.join(lines))
