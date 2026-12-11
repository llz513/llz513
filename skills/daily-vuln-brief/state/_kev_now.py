import json, io, sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
snap = json.load(open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'last-brief.json'), encoding='utf-8'))
seen = snap['seen_ids']
kev = json.load(open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'kev-cache.json'), encoding='utf-8'))
vs = kev.get('vulnerabilities', [])
print('kev total', len(vs), 'fetched', snap.get('kev_fetched'))
recent = [v for v in vs if v.get('dateAdded', '') >= '2026-11-20']
print('dateAdded>=2026-11-20:', len(recent))
new_kev = []
for v in recent:
    c = v['cveID']
    tag = 'seen' if c in seen else '*** NEW ***'
    print(v['dateAdded'], c, v.get('vendorProject'), v.get('product'), tag, v.get('vulnerabilityName','')[:60])
    if c not in seen:
        new_kev.append(v)
json.dump(new_kev, open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'kev-new-now.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
print('NEW KEV count:', len(new_kev))
