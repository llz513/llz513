import os
import subprocess, json, sys, re
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

CMD = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
TOKEN = 'ZTEpsiz8AhPV41tdOglczmPOn8c'


def run(*args):
    r = subprocess.run([CMD, *args], capture_output=True, text=True,
                       encoding='utf-8', errors='replace')
    try:
        return json.loads(r.stdout)
    except Exception:
        print('RAW', (r.stdout or '')[:300], (r.stderr or '')[:300])
        return {}


TARGETS = [
    ('kIqDC3', '趋势', 'CVE-2026-115560'),
    ('kIqDC3', '趋势', 'CVE-2026-3854'),
    ('32s1wX', '自定义', 'CVE-2025-30208'),
    ('32s1wX', '自定义', 'CVE-2025-29306'),
    ('3qMXRb', '扫描', 'CVE-2025-30208'),
    ('3qMXRb', '扫描', 'CVE-2025-29306'),
]

for sid, kind, cve in TARGETS:
    d = run('sheets', '+cells-search', '--spreadsheet-token', TOKEN,
            '--sheet-id', sid, '--find', cve)
    ms = (d.get('data') or {}).get('matches') or []
    rows = sorted({int(re.sub(r'\D', '', m['address'])) for m in ms})
    print(f'== {cve} [{kind}] {sid} rows={rows}')
    if not rows:
        continue
    rng = 'A%d:D%d' % (rows[0], rows[-1])
    if sid == 'kIqDC3':
        rng = 'A%d:H%d' % (rows[0], rows[-1])
    elif sid == '32s1wX':
        rng = 'A%d:H%d' % (rows[0], rows[-1])
    c = run('sheets', '+csv-get', '--spreadsheet-token', TOKEN,
            '--sheet-id', sid, '--range', rng)
    txt = (c.get('data') or {}).get('annotated_csv', '')
    print(txt[:900].replace('\\n', ' '))
    print()
