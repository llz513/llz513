import json, re, sys, io
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

data = json.load(open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-messages.json'), encoding='utf-8'))
items = data.get('data', {}).get('items', [])
print('messages:', len(items))

def collect_text(node, out):
    if isinstance(node, dict):
        if node.get('tag') == 'text' and 'text' in node:
            out.append(node['text'])
        for v in node.values():
            collect_text(v, out)
    elif isinstance(node, list):
        for x in node:
            collect_text(x, out)

results = []
for m in items:
    ct = m.get('create_time')
    mid = m.get('message_id')
    mtype = m.get('msg_type')
    body = m.get('body', {}).get('content', '')
    txt_parts = []
    try:
        body_json = json.loads(body)
        collect_text(body_json, txt_parts)
    except Exception:
        txt_parts.append(str(body)[:200])
    text = ''.join(txt_parts)
    cves = sorted(set(re.findall(r'CVE-\d{4}-\d{4,7}', text)))
    dates = re.findall(r'\u62ab\u9732\u65e5\u671f[::\s]*([0-9\u5e74\-/\.]{4,12})', text)  # 披露日期
    results.append({'create_time': ct, 'msg_type': mtype, 'id': mid, 'cves': cves, 'disclose_dates': dates, 'text': text[:300]})

for r in results:
    ts = ''
    try:
        import datetime
        ts = datetime.datetime.fromtimestamp(int(r['create_time'])/1000).strftime('%Y-%m-%d %H:%M')
    except Exception:
        ts = r['create_time']
    print('='*80)
    print(ts, r['msg_type'], 'CVEs:', r['cves'], '披露日期:', r['disclose_dates'])
    print(r['text'][:250])

json.dump(results, open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-parsed.json'),'w',encoding='utf-8'), ensure_ascii=False, indent=1)
