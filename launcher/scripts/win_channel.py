#!/usr/bin/env python3
"""Windows 靶机通道（2026-11-25）：WinRM(NTLM) 上传 + 执行 + 取回输出

不开 TrustedHosts（无需管理员），用 pywinrm NTLM 直连 5985。

用法：
  python win_channel.py --upload <本地文件> --remote "C:\\vuln-scan\\scripts\\x.py"
  python win_channel.py --run "<命令>" [--python]
  python win_channel.py --selftest <本地 vuls.py>     # 上传 + 用 agent python 执行并回显
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys

try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

try:
    import winrm
except ImportError:
    print(json.dumps({'ok': False, 'err': 'pywinrm 未安装：pip install pywinrm'}, ensure_ascii=False))
    sys.exit(2)

HOST = '10.22.16.83'
USER = 'administrator'
PWD = '1qaz@WSX'
AGENT_PY = r'C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\python.exe'
AGENT_ENV = r'C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\plugin\sdcommon'


def session(timeout=180):
    return winrm.Session(f'http://{HOST}:5985/wsman', auth=(USER, PWD), transport='ntlm',
                         read_timeout_sec=timeout, operation_timeout_sec=timeout - 10)


def upload(sess, local: str, remote: str, chunk: int = 2400, gz: bool = True):
    """分块上传（2026-11-25）

    单命令塞大 base64 会触发 WinRM「文件名或扩展名太长」（命令长度上限），
    改为每块 4000 base64 字符追加写，最后校验大小。
    """
    data = open(local, 'rb').read()
    tgt = remote
    use_gz = gz and len(data) > 2048
    if use_gz:
        import gzip as _gz
        data = _gz.compress(data, 6)
        tgt = remote + '.gz'
    b64 = base64.b64encode(data).decode()
    total = len(b64)
    ps_dir = (
        f'$d = Split-Path "{tgt}" -Parent; '
        f'if (-not (Test-Path $d)) {{ New-Item -ItemType Directory -Path $d -Force | Out-Null }}; '
        f'if (Test-Path "{tgt}") {{ Remove-Item "{tgt}" -Force }}; "prepared"'
    )
    sess.run_ps(ps_dir)
    sent = 0
    first = True
    while sent < total:
        part = b64[sent:sent + chunk]
        mode = 'Create' if first else 'Append'
        ps = (
            f'$b = [Convert]::FromBase64String("{part}"); '
            f'$fs = [IO.File]::Open("{tgt}", [IO.FileMode]::{mode}, [IO.FileAccess]::Write); '
            f'$fs.Write($b, 0, $b.Length); $fs.Close(); "ok"'
        )
        r = sess.run_ps(ps)
        if r.status_code != 0:
            return r.status_code, '', r.std_err.decode('utf-8', 'replace')[:400]
        sent += chunk
        first = False
    check = (
        f'@{{exists=(Test-Path "{tgt}"); size=(Get-Item "{tgt}").Length; '
        f'hash=(Get-FileHash "{tgt}" -Algorithm SHA256).Hash}} | ConvertTo-Json -Compress'
    )
    r = sess.run_ps(check)
    out = r.std_out.decode('utf-8', 'replace').strip()
    if use_gz:
        ps = (
            f'$in = [IO.File]::OpenRead("{tgt}"); '
            f'$gz = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress); '
            f'$out = [IO.File]::Create("{remote}"); $gz.CopyTo($out); $out.Close(); $gz.Close(); $in.Close(); '
            f'Remove-Item "{tgt}" -Force; '
            f'@{{exists=(Test-Path "{remote}"); size=(Get-Item "{remote}").Length}} | ConvertTo-Json -Compress'
        )
        r2 = sess.run_ps(ps)
        out = out + ' | inflated=' + r2.std_out.decode('utf-8', 'replace').strip()
    return r.status_code, out, r.std_err.decode('utf-8', 'replace').strip()


def run_py(sess, script: str, timeout_note: str = ''):
    ps = (
        f'$env:SD_PLUGIN_DIR = "{AGENT_ENV}"; '
        f'& "{AGENT_PY}" "{script}" 2>&1 | Out-String'
    )
    r = sess.run_ps(ps)
    return r.status_code, r.std_out.decode('utf-8', 'replace'), r.std_err.decode('utf-8', 'replace')


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--upload')
    ap.add_argument('--remote')
    ap.add_argument('--run')
    ap.add_argument('--python', action='store_true')
    ap.add_argument('--selftest')
    args = ap.parse_args()

    try:
        sess = session()
    except Exception as e:
        print(json.dumps({'ok': False, 'err': f'WinRM 连接失败: {e}'}, ensure_ascii=False))
        return 3

    if args.selftest:
        remote = r'C:\vuln-scan\scripts\vuls_133968_win.py'
        rc, out, err = upload(sess, args.selftest, remote)
        print('[upload]', out or err)
        rc2, out2, err2 = run_py(sess, remote)
        print('[run] rc=', rc2)
        print(out2.strip()[:4000])
        if err2.strip():
            print('[stderr]', err2.strip()[:600])
        return 0

    if args.upload and args.remote:
        rc, out, err = upload(sess, args.upload, args.remote)
        print(out or err)
        return 0 if 'exists' in (out or '') else 1

    if args.run:
        ps = args.run
        r = sess.run_ps(ps)
        print('rc=', r.status_code)
        print(r.std_out.decode('utf-8', 'replace'))
        if r.std_err:
            print('[stderr]', r.std_err.decode('utf-8', 'replace')[:800])
        return 0
    return 1


if __name__ == '__main__':
    sys.exit(main())
