#!/usr/bin/env python3
"""DSM 发包校验（0 LLM，确定性脚本，2026-11-25）

替代 dpi_dsmverify 步里模型手工编排（今天这里跑了 ~30 分钟且挂起过一次）：
  1. 前置检查：DSM 上是否有该 CVE 规则、靶机回放服务是否常驻
  2. 调 dpi_cve_poc_test.py 做 pcap 回放 + 截图（规则开启图 / 事件列表 / 事件数据 / 合成图）
  3. 输出 DPI_POC_DELIVERABLE 摘要 + 把产物拷到本步 artifacts 目录

用法：
  python dsm_verify_run.py --cve CVE-x --out <artifacts 目录> [--pcap pcap路径] [--no-screenshot]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


SCRIPTS = str(ROOT / 'dpi-dsm-cve-deploy' / 'reference' / 'scripts')   # 必须用可写盘：本 venv 对项目根只读，写不了 dsm_cookies.json
PY = os.path.join(SCRIPTS, '.venv', 'Scripts', 'python.exe')
PIC = str(ROOT / 'dpi-dsm-cve-deploy' / 'reference' / 'picture')


def run(cmd, cwd=None, timeout=1800):
    env = dict(os.environ)
    env['TEMP'] = str(ROOT / 'tmp')
    env['TMP'] = str(ROOT / 'tmp')
    env['PYTHONPATH'] = SCRIPTS
    p = subprocess.run(cmd, cwd=cwd or SCRIPTS, capture_output=True, text=True,
                       encoding='utf-8', errors='replace', timeout=timeout, env=env)
    return p.returncode, (p.stdout or '') + (p.stderr or '')


def check_rule(cve: str):
    rc, out = run([PY, os.path.join(SCRIPTS, 'dsm_update_rule.py'), 'show', '--cve', cve], timeout=180)
    ok = 'id=' in out and 'NOT FOUND' not in out
    lines = [l for l in out.splitlines() if l.strip()]
    return ok, (lines[1] if len(lines) > 1 else out[:200])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--cve', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--pcap', default='')
    ap.add_argument('--no-screenshot', action='store_true')
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    report = {'cve': args.cve, 'checks': {}, 'deliverable': {}, 'ok': False}

    # 1) 规则存在性
    ok_rule, rule_info = check_rule(args.cve)
    report['checks']['rule_on_dsm'] = {'ok': ok_rule, 'info': rule_info}
    print(f'[check] DSM 规则: {"OK" if ok_rule else "MISSING"} | {rule_info}')
    if not ok_rule:
        json.dump(report, open(os.path.join(args.out, 'dsmverify-report.json'), 'w', encoding='utf-8'),
                  ensure_ascii=False, indent=2)
        print('[fail] DSM 上没有该 CVE 的规则，先做导入'); return 2

    # 2) pcap 到位：按 dpi_cve_poc_test 的命名约定放成 <CVE>.attack.pcap 并显式透传
    pcap_arg = ''
    if args.pcap and os.path.exists(args.pcap):
        dst = os.path.join(str(ROOT / 'dpi-dsm-cve-deploy' / 'reference' / 'pcaps'),
                           '%s.attack.pcap' % args.cve)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(args.pcap, dst)
        pcap_arg = dst
        report['checks']['pcap'] = dst
        print('[copy] pcap ->', dst)
    elif args.pcap:
        print('[warn] 指定的 pcap 不存在:', args.pcap)

    # 3) 回放 + 截图（一条命令）
    cmd = [PY, os.path.join(SCRIPTS, 'dpi_cve_poc_test.py'), args.cve, '--no-browser']
    if pcap_arg:
        cmd += ['--pcap', pcap_arg]      # 关键：显式透传，否则脚本回退到默认 attack.pcap
    if not args.no_screenshot:
        cmd.append('--screenshot-payload')
    print('[run]', ' '.join(os.path.basename(c) if i == 1 else c for i, c in enumerate(cmd)))
    rc, out = run(cmd)
    tail = out[-3000:]
    print(tail[-1200:])
    report['run_rc'] = rc

    # 4) 收集产物
    arts = []
    for fn in (f'payload_composite_{args.cve}.png', f'payload_logs_list_{args.cve}.png',
               f'payload_log_data_{args.cve}.png', 'rule_open.png'):
        src = os.path.join(PIC, fn)
        if os.path.exists(src):
            dst = os.path.join(args.out, fn)
            shutil.copy2(src, dst)
            arts.append(dst)
    report['deliverable'] = {'artifacts': arts, 'manual_retest': 'manual_retest' in out and 'manual_retest: ' in out and bool(re.search(r'manual_retest:\s*\S', out))}
    report['ok'] = rc == 0 and len(arts) > 0
    json.dump(report, open(os.path.join(args.out, 'dsmverify-report.json'), 'w', encoding='utf-8'),
              ensure_ascii=False, indent=2)
    print(f'[done] rc={rc} 产物={len(arts)} 张 | ok={report["ok"]}')
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
