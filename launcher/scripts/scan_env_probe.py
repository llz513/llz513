#!/usr/bin/env python3
"""扫描环境探测与复用判定（0 LLM，2026-11-25）

scan_deploy 步今天跑了 70+ 分钟，主因是每次从头部署双平台环境。
本脚本先探测目标环境现状，再决定「复用 / 增量部署 / 全量部署」：

用法：
  python scan_env_probe.py --linux 10.22.16.81 --windows 10.22.16.83 [--product monailabel] [--out <dir>]
输出 JSON：{ linux: {reachable, containers[], dirs[]}, windows: {...}, decision }
decision: reuse | incremental | full
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys


def sh(cmd, timeout=25):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           encoding='utf-8', errors='replace', timeout=timeout)
        return p.returncode, (p.stdout or '') + (p.stderr or '')
    except Exception as e:  # noqa: BLE001
        return 1, str(e)


def probe_linux(host: str, product: str):
    res = {'host': host, 'reachable': False, 'containers': [], 'dirs': []}
    rc, out = sh(f'ssh -o BatchMode=yes -o ConnectTimeout=8 root@{host} "echo OK; docker ps --format \'{{{{.Names}}}}|{{{{.Image}}}}|{{{{.Status}}}}\'"')
    if 'OK' not in out:
        res['error'] = out[:200]
        return res
    res['reachable'] = True
    for line in out.splitlines():
        if '|' in line and 'Names' not in line:
            name, image, status = (line.split('|') + ['', ''])[:3]
            res['containers'].append({'name': name.strip(), 'image': image.strip(), 'status': status.strip()})
    if product:
        rc2, out2 = sh(f'ssh -o BatchMode=yes root@{host} "ls -d /root/{product}* /opt/{product}* 2>/dev/null | head -5"')
        res['dirs'] = [l.strip() for l in out2.splitlines() if l.strip()]
    return res


def probe_windows(host: str):
    res = {'host': host, 'reachable': False, 'dirs': [], 'python': False}
    rc, out = sh(f'ping -n 1 -w 1500 {host}')
    if 'TTL=' not in out and 'ttl=' not in out:
        res['error'] = 'ping 不通'
        return res
    res['reachable'] = True
    rc2, out2 = sh(f'powershell -NoProfile -Command "Test-Path C:\\\\scan-env; Test-Path C:\\\\vuln-scan"')
    res['dirs_found'] = out2.strip().splitlines()
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--linux', default='')
    ap.add_argument('--windows', default='')
    ap.add_argument('--product', default='')
    ap.add_argument('--out', default='')
    args = ap.parse_args()

    out = {'linux': probe_linux(args.linux, args.product) if args.linux else None,
           'windows': probe_windows(args.windows) if args.windows else None}

    lx = out['linux'] or {}
    reuse_names = [c['name'] for c in lx.get('containers', []) if args.product and args.product in c['name']]
    if lx.get('reachable') and reuse_names:
        out['decision'] = 'reuse'
        out['reason'] = 'Linux 上已有对应容器，直接复用，不重新拉起：' + ','.join(reuse_names)
    elif lx.get('reachable'):
        out['decision'] = 'incremental'
        out['reason'] = 'Linux 可达但无对应容器：只补起容器，不重装依赖'
    else:
        out['decision'] = 'full'
        out['reason'] = 'Linux 不可达或探测失败：需完整部署'

    print(json.dumps(out, ensure_ascii=False, indent=2))
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        p = os.path.join(args.out, 'env-probe.json')
        open(p, 'w', encoding='utf-8').write(json.dumps(out, ensure_ascii=False, indent=2))
        print('[saved]', p)
    return 0


if __name__ == '__main__':
    sys.exit(main())
