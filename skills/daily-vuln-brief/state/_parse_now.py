import json, re, io, sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
data = json.load(open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-msgs-now.json'), encoding='utf-8-sig'))
items = data['data']['messages']
out = []
for m in items:
    c = m.get('content') or ''
    cves = re.findall(r'CVE-\d{4}-\d{4,7}', c)
    dm = re.search(r'\*\*披露日期\*\*\s*\n?\s*([0-9\-]+)', c)
    reason = re.search(r'\*\*推送原因\*\*:\s*(.*)', c)
    title = re.search(r'<card title="([^"]+)">', c)
    out.append({'mid': m['message_id'], 'time': m['create_time'], 'cves': sorted(set(cves)),
                'disclosed': dm.group(1) if dm else None,
                'reason': reason.group(1).strip() if reason else None,
                'title': (title.group(1) if title else c[:60])[:90]})
json.dump(out, open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-items-now.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
for o in out:
    print(o['time'], o['disclosed'], o['reason'], ','.join(o['cves']), o['title'][:70])
