#!/usr/bin/env python3
"""多段 rulexml 合并成一条规则（状态段自动错开，2026-11-25 落地）

今天 CVE-2026-129242 手工合并两条规则时踩了两个坑：
  1) 两段都用 state 1..5 → 状态号冲突，必须错开；
  2) `stateset 0` 是复位语义，**不能**跟着平移（第一次误平移成 stateset 10，静态检查抓不到）。
本工具把这两条固化，并在合并后自动跑三包回归（攻击/良性/近邻）。

用法：
  python merge_rules.py --out merged.rulexml a.rulexml b.rulexml [c.rulexml ...]
  python merge_rules.py --out merged.rulexml --verify VALIDATOR_DIR --attack a.pcap --benign b.pcap a.rulexml b.rulexml
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

STATE_STEP = 10   # 每条后续规则的状态段步长


def shift_states(text: str, delta: int) -> str:
    """平移 state="N" 与 stateset N；stateset 0 保持不动（复位语义）。"""
    out = re.sub(r'state="(\d+)"', lambda m: f'state="{int(m.group(1)) + delta}"', text)

    def rep(m):
        n = int(m.group(1))
        return 'stateset 0;' if n == 0 else f'stateset {n + delta};'
    return re.sub(r'stateset (\d+);', rep, out)


def merge(files: list[str]) -> str:
    parts = []
    for i, f in enumerate(files):
        txt = open(f, encoding='utf-8').read().strip()
        if i == 0:
            parts.append(txt)
        else:
            parts.append(shift_states(txt, STATE_STEP * i))
    return '\n'.join(parts) + '\n'


def run_validator(val_dir: str, rule: str) -> int:
    py = sys.executable
    r = subprocess.run([py, os.path.join(val_dir, 'tools', 'rule_validator.py'), 'check-rulexml', rule],
                       capture_output=True, text=True, encoding='utf-8', errors='replace', cwd=val_dir)
    out = (r.stdout or '') + (r.stderr or '')
    print('[static]', '通过' if r.returncode == 0 else f'失败 rc={r.returncode}')
    for line in out.splitlines():
        if any(k in line for k in ('结论', '错误', '警告')):
            print('   ', line.strip())
    return r.returncode


def run_pcap(val_dir: str, rule: str, pcap: str, expect_hit: bool) -> bool:
    py = sys.executable
    r = subprocess.run([py, os.path.join(val_dir, 'tools', 'offline_pcap_validate.py'), rule, pcap],
                       capture_output=True, text=True, encoding='utf-8', errors='replace', cwd=val_dir)
    out = (r.stdout or '') + (r.stderr or '')
    hit = '模型命中' in out and '模型未命中' not in out
    ok = (hit == expect_hit)
    print(f'[pcap] {os.path.basename(pcap)} 期望={"命中" if expect_hit else "不命中"} 实际={"命中" if hit else "不命中"} -> {"OK" if ok else "FAIL"}')
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('files', nargs='+')
    ap.add_argument('--out', required=True)
    ap.add_argument('--verify', default='', help='validator 目录（给了就做静态+三包回归）')
    ap.add_argument('--attack', default='')
    ap.add_argument('--benign', default='')
    ap.add_argument('--neighbor', default='')
    args = ap.parse_args()

    merged = merge(args.files)
    open(args.out, 'w', encoding='utf-8', newline='').write(merged)
    print(f'[merge] {len(args.files)} 条规则 → {args.out}（{len(merged.splitlines())} 行）')
    print(merged)

    if not args.verify:
        return 0
    rc = run_validator(args.verify, args.out)
    ok = rc == 0
    if args.attack:
        ok &= run_pcap(args.verify, args.out, args.attack, True)
    if args.benign:
        ok &= run_pcap(args.verify, args.out, args.benign, False)
    if args.neighbor:
        ok &= run_pcap(args.verify, args.out, args.neighbor, False)
    print('[result]', 'ALL PASS' if ok else 'FAIL')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
