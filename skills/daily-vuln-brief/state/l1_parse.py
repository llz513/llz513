import os
import subprocess, json, sys, datetime, re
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
json.dump(items, open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-items.json'), 'w', encoding='utf-8'),
          ensure_ascii=False, indent=1)


def flat_text(content):
    """interactive card -> concatenated text"""
    try:
        obj = json.loads(content)
    except Exception:
        return content
    out = []

    def walk(o):
        if isinstance(o, dict):
            if o.get('tag') == 'text' and 'text' in o:
                out.append(str(o['text']))
            elif o.get('tag') == 'a':
                out.append(str(o.get('href', '')))
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return '\n'.join(out)


rows = []
for m in items:
    ts = int(m.get('create_time', '0')) / 1000
    t = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M')
    raw = (m.get('body') or {}).get('content', '')
    txt = flat_text(raw)
    cves = sorted(set(re.findall(r'CVE-\d{4}-\d{4,7}', raw)))
    title = ''
    try:
        title = json.loads(raw).get('title', '')
    except Exception:
        pass
    disc = ''
    md = re.search(r'披露日期\s*[\n:：]*\s*(\d{4}-\d{2}-\d{2})', txt)
    if md:
        disc = md.group(1)
    sev = ''
    if '严重' in txt[:80]:
        sev = '严重'
    elif '高危' in txt[:80]:
        sev = '高危'
    poc = '有Poc' in txt or '有 POC' in txt or 'POC 已' in txt
    rows.append({'time': t, 'title': title, 'cves': cves, 'disc': disc,
                 'sev': sev, 'poc': poc, 'text': txt[:600]})

print('total', len(rows))
for x in rows:
    print(f"{x['time']} | {x['sev']} | disc={x['disc'] or '-'} | poc={x['poc']} | {','.join(x['cves']) or 'NO-CVE'} | {x['title'][:70]}")
json.dump(rows, open(str(ROOT / 'skills' / 'daily-vuln-brief' / 'state' / 'l1-parsed.json'), 'w', encoding='utf-8'),
          ensure_ascii=False, indent=1)
