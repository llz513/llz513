import os
import subprocess, json, sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
CLI = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
TOK = 'ZTEpsiz8AhPV41tdOglczmPOn8c'
r = subprocess.run([CLI,'sheets','+csv-get','--spreadsheet-token',TOK,'--sheet-id','32s1wX','--range','A854:H854','--format','json'],
                   capture_output=True, text=True, encoding='utf-8', errors='replace')
print(r.stdout[:2000])
