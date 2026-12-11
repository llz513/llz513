#!/usr/bin/env python3
"""DPI 规则全链验证（本地验证 → DSM 导入 → 平台发包校验）一条命令（2026-11-25）

对应应急流程里合并后的 `dpi_ruleverify` 步（用户定的产物文件夹口径：三步一个文件夹）。

用法：
  python dpi_ruleverify_all.py --cve CVE-x --rulexml r.rulexml --attack a.pcap \
      --benign b.pcap --out <artifacts 目录> [--identifier 4000xxx] [--name-zh "..."] \
      [--name-en "..."] [--skip-import]

退出码：0 全通过；2 本地验证失败；3 导入失败；4 发包校验失败
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


VAL = str(ROOT / 'rule_create' / 'dpi-rule-validator-1.5.14-windows-x64')
SCRIPTS = str(ROOT / 'dpi-dsm-cve-deploy' / 'reference' / 'scripts')
PY = sys.executable
# DSM 侧脚本依赖 playwright → 优先用 reference venv 的解释器（2026-11-25 修）
_VENV = str(ROOT / 'dpi-dsm-cve-deploy' / 'reference' / 'scripts' / '.venv' / 'Scripts' / 'python.exe')
DSM_PY = _VENV if os.path.exists(_VENV) else PY


def run(cmd, cwd=None, timeout=900):
    env = dict(os.environ)
    env['TEMP'] = str(ROOT / 'tmp')
    env['TMP'] = str(ROOT / 'tmp')
    env['PYTHONPATH'] = SCRIPTS
    p = subprocess.run(cmd, cwd=cwd or VAL, capture_output=True, text=True,
                       encoding='utf-8', errors='replace', timeout=timeout, env=env)
    return p.returncode, (p.stdout or '') + (p.stderr or '')


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--cve', required=True)
    ap.add_argument('--rulexml', required=True)
    ap.add_argument('--attack', default='')
    ap.add_argument('--benign', default='')
    ap.add_argument('--out', required=True)
    ap.add_argument('--identifier', default='')
    ap.add_argument('--name-zh', default='')
    ap.add_argument('--name-en', default='')
    ap.add_argument('--skip-import', action='store_true')
    ap.add_argument('--local-only', action='store_true',
                    help='只做本地静态+离线校验（生成文件之前跑）')
    ap.add_argument('--no-rename', action='store_true',
                    help='更新已有规则时不再改名（保留平台当前名称，推荐默认开启）')
    ap.add_argument('--dsm-only', action='store_true',
                    help='只做 DSM 导入+发包测试+事件截图（生成文件之后跑）')
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    rep = {'cve': args.cve, 'steps': {}, 'ok': False}

    if args.dsm_only:
        rep['steps']['local'] = {'ok': True, 'note': '本地校验已在生成前完成'}
        print('[dsm-only] 跳过本地校验，直接导入+发包测试')
    # ---------- 1) 本地验证 ----------
    if args.dsm_only:
        rc, out = 0, '（跳过）'
    else:
        rc, out = run([PY, os.path.join(VAL, 'tools', 'rule_validator.py'), 'check-rulexml', args.rulexml])
    rep['steps']['static'] = {'rc': rc, 'ok': rc == 0,
                             'detail': [l for l in out.splitlines() if '结论' in l or '错误' in l][:2]}
    print('[1/3] 静态校验 rc=%s %s' % (rc, rep['steps']['static']['detail']))
    if rc != 0:
        json.dump(rep, open(os.path.join(args.out, 'ruleverify-report.json'), 'w', encoding='utf-8'),
                  ensure_ascii=False, indent=2)
        return 2

    for role, pcap in (('attack', args.attack), ('benign', args.benign)):
        if not pcap:
            continue
        rc2, out2 = run([PY, os.path.join(VAL, 'tools', 'offline_pcap_validate.py'), args.rulexml, pcap])
        # 判定口径（2026-11-25 修）：chunked 响应会让校验器整体输出「无法判定」，
        # 但节点级轨迹（到达 drop/log）是可信的，此时按命中处理。
        _model_hit = ('模型命中' in out2 and '模型未命中' not in out2)
        _node_hit = bool(__import__('re').search(r'到达\s*(drop|log)', out2))
        hit = _model_hit or _node_hit
        expect = (role == 'attack')
        ok = (hit == expect)
        rep['steps'][f'pcap_{role}'] = {'ok': ok, 'hit': hit, 'expect': expect}
        print(f'[1/3] {role} pcap: {"命中" if hit else "未命中"} → {"OK" if ok else "FAIL"}')
        if not ok:
            json.dump(rep, open(os.path.join(args.out, 'ruleverify-report.json'), 'w', encoding='utf-8'),
                      ensure_ascii=False, indent=2)
            return 2
    if args.local_only:
        # 阶段一：只做本地静态+离线校验（生成文件之前），绝不触发 pack/导入
        rep['ok'] = all(v.get('ok', True) for k, v in rep['steps'].items() if isinstance(v, dict))
        json.dump(rep, open(os.path.join(args.out, 'ruleverify-report.json'), 'w', encoding='utf-8'),
                  ensure_ascii=False, indent=2)
        print('[local-only] ok =', rep['ok'])
        return 0 if rep['ok'] else 2


    # ---------- 2) 导入 DSM ----------
    if not args.skip_import:
        ident = args.identifier or ''
        name_zh = args.name_zh or f'{args.cve} 相关漏洞'
        # 先看平台是否已有该规则 → 有则改名+换规则；没有则走 pack_release 生成条目再导入
        rc3, out3 = run([DSM_PY, os.path.join(SCRIPTS, 'dsm_update_rule.py'), 'show', '--cve', args.cve],
                        cwd=SCRIPTS, timeout=300)
        exists = rc3 == 0 and 'id=' in out3 and 'NOT FOUND' not in out3
        if exists and ident:
            if args.no_rename:
                rc4, out4 = 0, '（跳过 rename）'
            else:
                rc4, out4 = run([DSM_PY, os.path.join(SCRIPTS, 'dsm_update_rule.py'), 'rename', '--cve', args.cve,
                             '--name-zh', name_zh] + (['--name-en', args.name_en] if args.name_en else []),
                            cwd=SCRIPTS, timeout=300)
            rc5, out5 = run([DSM_PY, os.path.join(SCRIPTS, 'dsm_update_rule.py'), 'setxml', '--cve', args.cve,
                             '--rulexml', args.rulexml], cwd=SCRIPTS, timeout=300)
            ok_imp = (rc4 == 0 and rc5 == 0)
            rep['steps']['import'] = {'mode': 'update-existing', 'ok': ok_imp,
                                      'rename_rc': rc4, 'setxml_rc': rc5}
            print(f'[2/3] 更新已有规则: rename rc={rc4} setxml rc={rc5}')
        else:
            # 生成条目 → 导入向导
            pack_out = os.path.join(args.out, '_import')
            cmd = [PY, str(ROOT / 'launcher' / 'scripts' / 'pack_release.py'), '--cve', args.cve,
                   '--rulexml', args.rulexml, '--out', pack_out,
                   '--name-zh', name_zh]
            if ident:
                cmd += ['--identifier', ident]
            if args.name_en:
                cmd += ['--name-en', args.name_en]
            rc6, out6 = run(cmd, cwd=str(ROOT), timeout=300)
            rule_file = os.path.join(str(ROOT / 'rule_create' / '规则文件'), f'{args.cve}.xml')
            rc7, out7 = run([DSM_PY, os.path.join(SCRIPTS, 'dsm_rule_import.py'), rule_file],
                            cwd=SCRIPTS, timeout=900)
            ok_imp = rc6 == 0 and os.path.exists(rule_file)
            rep['steps']['import'] = {'mode': 'new', 'ok': ok_imp, 'pack_rc': rc6, 'import_rc': rc7}
            print(f'[2/3] 新规则导入: pack rc={rc6} import rc={rc7}')
        if not rep['steps']['import']['ok']:
            json.dump(rep, open(os.path.join(args.out, 'ruleverify-report.json'), 'w', encoding='utf-8'),
                      ensure_ascii=False, indent=2)
            return 3
    else:
        rep['steps']['import'] = {'mode': 'skipped', 'ok': True}

    # ---------- 3) 平台发包校验 ----------
    rc8, out8 = run([PY, str(ROOT / 'launcher' / 'scripts' / 'dsm_verify_run.py'), '--cve', args.cve, '--out', args.out]
                    + (['--pcap', args.attack] if args.attack else []),
                    cwd=str(ROOT), timeout=2400)
    rep['steps']['dsmverify'] = {'rc': rc8, 'ok': rc8 == 0}
    print(f'[3/3] 发包校验 rc={rc8}')
    rep['ok'] = rc8 == 0
    json.dump(rep, open(os.path.join(args.out, 'ruleverify-report.json'), 'w', encoding='utf-8'),
              ensure_ascii=False, indent=2)
    print('[done] ok =', rep['ok'])
    return 0 if rep['ok'] else 4


if __name__ == '__main__':
    sys.exit(main())
