import os
import subprocess, json, sys, io, re, datetime
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

CLI = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
all_items = []
page_token = None
while True:
    params = {"container_id_type":"chat","container_id":"oc_650e5412e4cda33d972cc8241a3f6b8b","sort_type":"ByCreateTimeDesc","page_size":"50"}
    if page_token:
        params['page_token'] = page_token
    r = subprocess.run([CLI,'api','GET','/open-apis/im/v1/messages','--params',json.dumps(params),'--format','json'],
                       capture_output=True, text=True, encoding='utf-8', errors='replace')
    d = json.loads(r.stdout)
    dd = d.get('data', {})
    items = dd.get('items', [])
    if not items:
        break
    all_items.extend(items)
    last_ts = datetime.datetime.fromtimestamp(int(items[-1]['create_time'])/1000)
    print('page fetched', len(items), 'last:', last_ts.strftime('%Y-%m-%d %H:%M'))
    if last_ts < datetime.datetime(2026, 11, 19):
        break
    if not dd.get('has_more'):
        break
    page_token = dd.get('page_token')
    if not page_token:
        break

print('TOTAL:', len(all_items))
json.dump(all_items, open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-all-messages.json'),'w',encoding='utf-8'), ensure_ascii=False)
