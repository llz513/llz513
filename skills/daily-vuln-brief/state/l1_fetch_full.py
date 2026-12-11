import os
import subprocess, json, datetime, re, sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout.reconfigure(encoding='utf-8', errors='replace')

CMD = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
params = json.dumps({
    "container_id_type": "chat",
    "container_id": "oc_650e5412e4cda33d972cc8241a3f6b8b",
    "sort_type": "ByCreateTimeDesc",
    "page_size": "50",
}, ensure_ascii=False)

r = subprocess.run([CMD, 'api', 'GET', '/open-apis/im/v1/messages',
                    '--params', params, '--format', 'json'],
                   capture_output=True, text=True, encoding='utf-8', errors='replace')
d = json.loads(r.stdout)
items = (d.get('data') or {}).get('items') or []
out = []
for m in items:
    ts = int(m.get('create_time', '0')) / 1000
    t = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M')
    body = (m.get('body') or {}).get('content', '')
    mt = m.get('msg_type')
    texts = []
    if mt == 'text':
        try:
            texts.append(json.loads(body).get('text', body))
        except Exception:
            texts.append(body)
    else:
        try:
            c = json.loads(body)
            def walk(o):
                if isinstance(o, dict):
                    if o.get('tag') == 'text':
                        texts.append(o.get('text', ''))
                    elif o.get('tag') == 'a':
                        texts.append(o.get('text', '') + '(' + o.get('href', '') + ')')
                    for v in o.values():
                        walk(v)
                elif isinstance(o, list):
                    for v in o:
                        walk(v)
            walk(c)
            texts.insert(0, c.get('title', ''))
        except Exception:
            texts.append(body)
    full = ''.join(texts)
    full = re.sub(r'\n+', '\n', full)
    out.append(f'===== {t} | {mt} =====\n{full}')

open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-parsed-full.txt'), 'w', encoding='utf-8').write('\n\n'.join(out))
print('items=', len(items))
# print only messages from 11-21 onward
for blk in out:
    if blk.startswith('===== 2026-11-2') :
        first = blk.split('\n')[0]
        cves = re.findall(r'CVE-\d{4}-\d{4,7}', blk)
        print(first, '| cves:', cves)
