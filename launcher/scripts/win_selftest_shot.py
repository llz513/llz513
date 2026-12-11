#!/usr/bin/env python3
"""Windows 靶机实跑 + 真实截图（2026-11-25）
依赖：WinRM 通 + 目标存在交互式 RDP 会话（10.22.16.83 为 SessionId=2）。

流程：上传脚本 → 用 schtasks /it 在交互会话里开可见控制台跑 vuls.py →
      在会话内截屏（System.Drawing）→ 回传 PNG。
"""
from __future__ import annotations

import base64
import sys
import time
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

from winrm import Session

HOST, USER, PWD = '10.22.16.83', 'administrator', '1qaz@WSX'
AGENT_PY = r'C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\python.exe'
AGENT_ENV = r'C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\plugin\sdcommon'
SCRIPT = r'C:\vuln-scan\scripts\vuls_133968_win.py'
OUTTXT = r'C:\vuln-scan\win_run_out.txt'
PNG = r'C:\vuln-scan\win-selftest.png'

SHOT_PS = r'''Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [System.Windows.Forms.SystemInformation]::VirtualScreen
$bmp = New-Object System.Drawing.Bitmap($b.Width, $b.Height)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size)
$bmp.Save('__PNG__', [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
"shot ok " + $b.Width + "x" + $b.Height
'''

RUN_BAT = r'''@echo off
title CVE-2026-133968 Windows scan selftest
set SD_PLUGIN_DIR=__ENV__
echo === vuls.py run at %DATE% %TIME% ===
"__PY__" "__SCRIPT__" 2>&1 | powershell -NoProfile -Command "$input | Tee-Object -FilePath '__OUT__'"
echo.
echo === done, window closes in 20s ===
timeout /t 60 >nul
'''


def sess():
    return Session(f'http://{HOST}:5985/wsman', auth=(USER, PWD), transport='ntlm',
                   read_timeout_sec=300, operation_timeout_sec=280)


def put_text(s, path, text, chunk=1800):
    b64 = base64.b64encode(text.encode('utf-8')).decode()
    s.run_ps(f'$d=Split-Path "{path}" -Parent; if(-not(Test-Path $d)){{New-Item -ItemType Directory -Path $d -Force|Out-Null}}; '
             f'if(Test-Path "{path}"){{Remove-Item "{path}" -Force}}; "ok"')
    first = True
    for i in range(0, len(b64), chunk):
        part = b64[i:i + chunk]
        mode = 'Create' if first else 'Append'
        r = s.run_ps(f'$b=[Convert]::FromBase64String("{part}"); '
                     f'$fs=[IO.File]::Open("{path}",[IO.FileMode]::{mode},[IO.FileAccess]::Write); '
                     f'$fs.Write($b,0,$b.Length); $fs.Close(); "ok"')
        if r.status_code != 0:
            return False, r.std_err.decode('utf-8', 'replace')[:200]
        first = False
    return True, 'uploaded'


def main() -> int:
    s = sess()
    shot_ps = SHOT_PS.replace('__PNG__', PNG)
    bat = (RUN_BAT.replace('__ENV__', AGENT_ENV).replace('__PY__', AGENT_PY)
           .replace('__SCRIPT__', SCRIPT).replace('__OUT__', OUTTXT))
    ok1, m1 = put_text(s, r'C:\vuln-scan\shot.ps1', shot_ps)
    ok2, m2 = put_text(s, r'C:\vuln-scan\run_win.bat', bat)
    print('upload shot.ps1:', ok1, m1, '| run_win.bat:', ok2, m2)

    # 在交互会话启动可见控制台（/it = interactive only）
    ps_create = (
        'schtasks /delete /tn DS_VULS_WIN /f 2>$null | Out-Null; '
        'schtasks /create /tn DS_VULS_WIN /tr "C:\\vuln-scan\\run_win.bat" /sc once /st 23:59 '
        '/ru administrator /rp "1qaz@WSX" /it /f | Out-String'
    )
    r = s.run_ps(ps_create)
    print('[create]', r.std_out.decode('utf-8', 'replace').strip()[:200])

    r = s.run_ps('schtasks /run /tn DS_VULS_WIN | Out-String')
    print('[run]', r.std_out.decode('utf-8', 'replace').strip()[:200])
    time.sleep(10)

    # 会话内截图
    ps_shot = (
        'schtasks /delete /tn DS_SHOT /f 2>$null | Out-Null; '
        'schtasks /create /tn DS_SHOT /tr "powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\\vuln-scan\\shot.ps1" '
        '/sc once /st 23:58 /ru administrator /rp "1qaz@WSX" /it /f | Out-Null; '
        'schtasks /run /tn DS_SHOT | Out-Null; Start-Sleep -Seconds 6; '
        '@{exists=(Test-Path "' + PNG + '"); size=(Get-Item "' + PNG + '" -ErrorAction SilentlyContinue).Length} | ConvertTo-Json -Compress'
    )
    r = s.run_ps(ps_shot)
    print('[shot]', r.std_out.decode('utf-8', 'replace').strip()[:300])

    # 取回文本输出 + PNG
    r = s.run_ps(f'if (Test-Path "{OUTTXT}") {{ Get-Content "{OUTTXT}" -Raw }} else {{ "NO_OUTPUT" }}')
    out = r.std_out.decode('utf-8', 'replace')
    open(str(ROOT / 'tmp' / 'win_run_out.txt'), 'w', encoding='utf-8').write(out)
    print('[out] 字符数', len(out))

    r = s.run_ps(f'if (Test-Path "{PNG}") {{ [Convert]::ToBase64String([IO.File]::ReadAllBytes("{PNG}")) }} else {{ "NOPNG" }}')
    b64 = r.std_out.decode('utf-8', 'replace').strip()
    if b64.startswith('NOPNG') or len(b64) < 100:
        print('[png] 未取到')
    else:
        raw = base64.b64decode(b64)
        open(str(ROOT / 'tmp' / 'win-selftest.png'), 'wb').write(raw)
        print('[png] 已保存 E:\\AI\\tmp\\win-selftest.png', len(raw), 'bytes')
    return 0


if __name__ == '__main__':
    sys.exit(main())
