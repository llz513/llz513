import os
import subprocess, json, sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
CLI = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
TOK = 'ZTEpsiz8AhPV41tdOglczmPOn8c'

def sheets(*args):
    r = subprocess.run([CLI,'sheets'] + list(args) + ['--format','json'], capture_output=True, text=True, encoding='utf-8', errors='replace')
    try:
        return json.loads(r.stdout)
    except Exception:
        print('RAW:', r.stdout[:800])
        print('ERR:', r.stderr[:300])
        return None

for cve in ['CVE-2026-129448','CVE-2026-123890','CVE-2025-42884','CVE-2026-76466','CVE-2026-90817']:
    print('#'*20, cve)
    for sid in ['32s1wX','kIqDC3','3qMXRb']:
        out = sheets('+cells-search','--spreadsheet-token',TOK,'--sheet-id',sid,'--find',cve)
        if out is None:
            print(sid, 'FAILED'); continue
        matches = out.get('data',{}).get('matches',[])
        addrs = [m.get('address') for m in matches]
        print(sid, 'matches:', addrs if addrs else 'NONE')
