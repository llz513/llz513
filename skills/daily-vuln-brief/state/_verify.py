import os
import subprocess, json, sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
CLI = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
r = subprocess.run([CLI,'api','GET','/open-apis/im/v1/messages/om_x100b7f092ca598b0cf9d14d5102f2c5','--format','json'],
                   capture_output=True, text=True, encoding='utf-8', errors='replace')
d = json.loads(r.stdout)
body = d.get('data',{}).get('items',[{}])[0].get('body',{}).get('content','')
print('len(content)=', len(body))
print(body[:400])
