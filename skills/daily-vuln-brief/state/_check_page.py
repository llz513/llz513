import json
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]


data = json.load(open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-messages.json'), encoding='utf-8'))
items = data.get('data', {}).get('items', [])
print('total:', len(items), 'has_more:', data.get('data', {}).get('has_more'), 'page_token:', data.get('data', {}).get('page_token'))
last = items[-1]
print('last msg create_time:', last.get('create_time'))
import datetime
print(datetime.datetime.fromtimestamp(int(last['create_time'])/1000).strftime('%Y-%m-%d %H:%M'))
