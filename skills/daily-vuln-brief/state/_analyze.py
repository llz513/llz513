import json, re, sys, io, datetime
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

items = json.load(open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-all-messages.json'), encoding='utf-8'))

def collect_text(node, out):
    if isinstance(node, dict):
        if node.get('tag') == 'text' and 'text' in node:
            out.append(node['text'])
        for v in node.values():
            collect_text(v, out)
    elif isinstance(node, list):
        for x in node:
            collect_text(x, out)

rows = []
for m in items:
    body = m.get('body', {}).get('content', '')
    parts = []
    try:
        collect_text(json.loads(body), parts)
    except Exception:
        parts.append(str(body))
    text = ''.join(parts)
    ts = datetime.datetime.fromtimestamp(int(m['create_time'])/1000).strftime('%Y-%m-%d %H:%M')
    cves = sorted(set(re.findall(r'CVE-\d{4}-\d{4,7}', text)))
    dd = re.findall(r'\u62ab\u9732\u65e5\u671f\s*([0-9]{4}[-\u5e74][0-9]{1,2}[-/\u6708][0-9]{1,2})', text)
    rows.append({'ts': ts, 'cves': cves, 'disclose': dd, 'text': text})

cutoff = datetime.datetime(2026, 11, 20)
print('=== 披露日期 2026-11-20 及以后的消息 ===')
fresh = [r for r in rows if any(d >= '2026-11-20' for d in r['disclose'])]
for r in fresh:
    print('-'*70)
    print(r['ts'], 'CVEs:', r['cves'], '披露:', r['disclose'])
    print(r['text'][:400])
print('fresh count:', len(fresh))

print()
print('=== 2026-11-19 23:32 之后推送的所有消息（含历史披露） ===')
for r in rows:
    if r['ts'] >= '2026-11-19 23:33':
        print(r['ts'], r['cves'], r['disclose'])
