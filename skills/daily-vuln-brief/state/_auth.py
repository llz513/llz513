import os
import subprocess, sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
CLI = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
for args in (['auth','status','--format','json'], ['auth','whoami','--format','json']):
    r = subprocess.run([CLI]+args, capture_output=True, text=True, encoding='utf-8', errors='replace')
    print('CMD:', args, 'rc=', r.returncode)
    print('OUT:', r.stdout[:1500])
    print('ERR:', r.stderr[:300])
