import json, sys, datetime, urllib.request, time
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout.reconfigure(encoding='utf-8', errors='replace')

STATE = str(ROOT / 'skills' / 'daily-vuln-brief' / 'state')
kev = json.load(open(STATE + r'\kev-today.json', encoding='utf-8-sig'))
vulns = kev.get('vulnerabilities', [])
print('KEV total:', len(vulns), 'catalogVersion:', kev.get('catalogVersion'))

today = datetime.date.today()
recent = [v for v in vulns
          if v.get('dateAdded') and (today - datetime.date.fromisoformat(v['dateAdded'])).days <= 3]
recent.sort(key=lambda v: v['dateAdded'], reverse=True)
print('\n--- KEV dateAdded 近3日 (%d) ---' % len(recent))
for v in recent:
    print(f"{v['dateAdded']} | {v['cveID']} | {v.get('vendorProject')} {v.get('product')} | {v.get('vulnerabilityName','')[:70]} | ransomware={v.get('knownRansomwareCampaignUse')}")

kev_ids = {v['cveID'] for v in vulns}
json.dump({v['cveID']: v.get('dateAdded') for v in vulns},
          open(STATE + r'\kev-index.json', 'w', encoding='utf-8'), ensure_ascii=False)

CAND = """CVE-2026-76466 CVE-2025-42884 CVE-2026-123890 CVE-2026-129448""".split()

print('\n--- KEV 命中（本批候选）---')
hit = [c for c in CAND if c in kev_ids]
for c in hit:
    print(' KEV', c, kev_ids and '')
print('none' if not hit else '')

print('\n--- EPSS ---')
epss = {}
CH = 12
for i in range(0, len(CAND), CH):
    chunk = CAND[i:i + CH]
    url = 'https://api.first.org/data/v1/epss?cve=' + ','.join(chunk)
    try:
        with urllib.request.urlopen(url, timeout=40) as f:
            d = json.loads(f.read().decode('utf-8'))
        for r in d.get('data', []):
            epss[r['cve']] = (float(r['epss']), float(r['percentile']), r.get('date'))
    except Exception as e:
        print('EPSS chunk fail', i, e)
    time.sleep(0.5)

for c in sorted(CAND, key=lambda x: epss.get(x, (0,))[0], reverse=True):
    if c in epss:
        p, pc, dt = epss[c]
        flag = 'KEV' if c in kev_ids else ''
        print(f'{c} epss={p:.4f} pct={pc:.4f} {dt} {flag}')
json.dump({k: v for k, v in epss.items()}, open(STATE + r'\epss-today.json', 'w', encoding='utf-8'))
