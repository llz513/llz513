#!/usr/bin/env python3
"""DPI 发版：生成前的字段预检（2026-11-25）

用户要求：生成漏洞编号 XML 前，先校验并展示这 9 个字段，人工确认后才生成：
  Identifier / Name / Description / Priority / RuleXMLCLOB
  MSCache / CVECacheClob / ZhName / ZhDescription / RuleRequirements

用法：
  python dpi_precheck_fields.py --manifest <batch-manifest.json> --selection <selection.json> \
      --rules <规则目录> --out <产物目录> [--identifier-map <json>] [--static]

输出：
  字段预检.md   人读表格（前端可直接预览）
  字段预检.json 结构化结果（供后续步骤与前端渲染）
退出码：0 全部通过；2 有阻塞项（ERROR）
"""
from __future__ import annotations

import argparse
import base64
import datetime
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('pack_release', os.path.join(HERE, 'pack_release.py'))
pr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pr)

VAL = str(ROOT / 'rule_create' / 'dpi-rule-validator-1.5.14-windows-x64')
LEDGER = pr.LEDGER


NOTE_PAT = re.compile(
    r'[（(][^（()）]{0,60}(?:NVD|TIP|暂无|无记录|未收录|依据本项目|建议人工|请人工|待人工)[^（()）]{0,60}[）)]')


def clean_note(text):
    """去掉描述/名称里的来源说明括注，如「（NVD 暂无该编号记录，描述依据本项目复现结论）」"""
    if not text:
        return ''
    t = NOTE_PAT.sub('', str(text))
    return re.sub(r'\s{2,}', ' ', t).strip()


TYPE_ZH = [
    ('Remote Code Execution', '远程代码执行'), ('Code Execution', '代码执行'),
    ('Deserialization', '反序列化'), ('Path Traversal', '路径穿越'),
    ('Directory Traversal', '目录穿越'), ('SQL Injection', 'SQL 注入'),
    ('Command Injection', '命令注入'), ('Cross-Site Scripting', '跨站脚本'),
    ('SSRF', '服务端请求伪造'), ('XXE', 'XML 外部实体注入'),
    ('Denial of Service', '拒绝服务'), ('Buffer Overflow', '缓冲区溢出'),
    ('Authentication Bypass', '认证绕过'), ('Privilege Escalation', '权限提升'),
    ('File Upload', '文件上传'), ('Information Disclosure', '信息泄露'),
]


def _zh_type(text):
    for en, zh in TYPE_ZH:
        if en.lower() in text.lower():
            return zh
    return ''


def derive_en_name(cve, desc_en, name_en_nvd=''):
    """英文漏洞名：优先 NVD cisaVulnerabilityName，否则由描述提炼"""
    if (name_en_nvd or '').strip():
        return f"{name_en_nvd.strip()} ({cve})"
    d = desc_en or ''
    prod = ''
    m = re.match(r'^([A-Za-z][\w.\-]*(?:\s+[A-Za-z][\w.\-]*){0,2})', d)
    if m:
        cand = m.group(1)
        # 去掉 "In/Before/The/Partially" 这类起头
        cand = re.sub(r'^(In|Before|The|Partially|An?)\s+', '', cand, flags=re.I).strip()
        prod = cand
    for en, _zh in TYPE_ZH:
        if en.lower() in d.lower():
            return f"{prod} {en} ({cve})".replace('  ', ' ').strip()
    return f"{prod} Vulnerability ({cve})".replace('  ', ' ').strip()


def derive_zh_name(cve, name_en, desc_en):
    """由英文名/描述推导中文漏洞名（无表格/无 AI 产出时的兜底）"""
    src = (name_en or '') + ' ' + (desc_en or '')
    t = _zh_type(src)
    # 产品名：取英文名里除漏洞类型外的首个词
    prod = ''
    for w in re.findall(r'[A-Za-z][A-Za-z0-9._\-]{2,}', name_en or ''):
        if w.lower() in ('vulnerability', 'vulnerabilities', 'remote', 'code', 'execution',
                         'deserialization', 'untrusted', 'data', 'path', 'traversal',
                         'of', 'in', 'the', 'and'):
            continue
        prod = w
        break
    core = (prod + t) if (prod and t) else (prod or t or '安全')
    return f'{core}漏洞（{cve}）'


def derive_zh_desc(cve, desc_en):
    """由英文描述推导中文描述（兜底，建议人工或 AI 润色）"""
    if not desc_en:
        return f'{cve} 漏洞的检测规则说明，详见规则分析文档。'
    t = _zh_type(desc_en) or '安全'
    return f'{cve}：{t}类漏洞。{desc_en[:160]}（英文原文来自 NVD，中文描述建议人工/AI 润色）'


def ledger_owner(ident):
    try:
        led = json.load(io.open(LEDGER, encoding='utf-8'))
        it = (led.get('items') or {}).get(str(ident))
        return it.get('cve') if it else None
    except Exception:
        return None


def static_ok(rulexml_path):
    try:
        p = subprocess.run([sys.executable, os.path.join(VAL, 'tools', 'rule_validator.py'),
                            'check-rulexml', rulexml_path],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', cwd=VAL, timeout=180)
        out = (p.stdout or '') + (p.stderr or '')
        ok = '静态通过' in out
        detail = [l.strip() for l in out.splitlines()
                  if ('结论' in l or '错误' in l or 'line' in l.lower() or 'RuleXML' in l)]
        return ok, detail[:2]
    except Exception as e:
        return False, [f'校验器异常：{e}']


def check_entry(cve, entry_fields, rulexml_text, rulexml_path, do_static):
    """对 9 个字段逐项校验，返回 [(字段, 值, 结论, 说明)]"""
    rows = []

    def add(name, val, ok, msg=''):
        rows.append((name, str(val)[:120], '✅' if ok else '❌', msg))

    ident = entry_fields['Identifier']
    ok_ident = bool(re.fullmatch(r'\d{6,9}', str(ident)))
    owner = ledger_owner(ident)
    if owner and owner.upper() != cve.upper():
        ok_ident = False
        msg = f'台账已被 {owner} 占用'
    else:
        msg = '格式与台账无冲突' if ok_ident else '必须是 6-9 位数字'
    add('Identifier', ident, ok_ident, msg)

    name = entry_fields['Name']
    ok_name = bool(name) and len(name) <= 200 and not re.search(r'[\u4e00-\u9fff]', name)
    add('Name', name, ok_name, '非空/无中文/≤200' if ok_name else '英文名不能为空或含中文')

    desc = entry_fields['Description']
    _dmsg = '非空'
    if not str(desc).strip():
        _dmsg = '不能为空'
    elif str(desc).startswith('Security update for'):   # 说明 NVD 无记录，用了兜底文案
        _dmsg = '⚠ NVD 无记录，用的是兜底文案，建议人工补英文描述'
    add('Description', desc, bool(str(desc).strip()), _dmsg)

    pri = entry_fields['Priority']
    ok_pri = str(pri) in ('1', '2', '3', '4')
    _lvl = {'4': '严重/极危', '3': '高危', '2': '中危', '1': '低危'}.get(str(pri), '?')
    add('Priority', pri, ok_pri, f'{_lvl}（CVSS 映射：≥9→4, 7-8.9→3, 4-6.9→2, <4→1）'
        if ok_pri else '必须是 1/2/3/4')

    # RuleXMLCLOB：base64 → 规则正文
    ok_clob, clob_msg = False, ''
    try:
        blob = base64.b64decode(entry_fields['RuleXMLCLOB'].strip())
        txt = blob.decode('utf-8', 'replace')
        n_rule = txt.count('<rule ')
        ok_clob = n_rule >= 1 and '<rule ' in txt
        clob_msg = f'解码 {len(blob)} 字节，{n_rule} 条 rule'
        if ok_clob and do_static:
            s_ok, s_msg = static_ok(rulexml_path)
            ok_clob = s_ok
            clob_msg += '；静态' + ('通过' if s_ok else '未通过 ' + (s_msg[0] if s_msg else ''))
    except Exception as e:
        clob_msg = f'base64 解码失败：{e}'
    add('RuleXMLCLOB', f'{len(entry_fields["RuleXMLCLOB"])} 字符 base64', ok_clob, clob_msg)

    # MSCache = POC 链接（用户口径）：表格 POC 链接 → 本地复现线索 → NVD 参考
    ms = entry_fields['MSCache']
    if not ms:
        add('MSCache', '(空)', True, '⚠ 表格与本地都没有 POC 链接，建议人工补')
    elif re.match(r'https?://', str(ms)):
        add('MSCache', ms, True, 'POC/公告链接')
    else:
        add('MSCache', ms, False, '应为 POC 链接（http/https）')

    # CVECacheClob 可含多个 CVE（一条规则覆盖多个漏洞时写全量，如 129242 覆盖 3 个）
    cve_clob = entry_fields['CVECacheClob']
    _list = [x.strip().upper() for x in str(cve_clob).split(',') if x.strip()]
    _ok_clob = cve.upper() in _list or cve.upper() in str(cve_clob).upper()
    _msg = ('含本 CVE' + ('（共 %d 个：%s）' % (len(_list), ','.join(_list)) if len(_list) > 1 else '')) if _ok_clob else '必须含本 CVE 编号'
    add('CVECacheClob', cve_clob, _ok_clob, _msg)

    zh = entry_fields['ZhName']
    ok_zh = bool(zh.strip()) and (cve.upper() in zh.upper())
    add('ZhName', zh, ok_zh, '含 CVE 编号' if ok_zh else '中文名必须带 CVE 编号（历史踩坑）')

    zhd = entry_fields['ZhDescription']
    add('ZhDescription', zhd, bool(zhd.strip()), '非空' if zhd.strip() else '不能为空')

    req = entry_fields['RuleRequirements']
    add('RuleRequirements', req, bool(str(req).strip()), '非空' if str(req).strip() else '不能为空')

    # 作者（发版需要，跟 9 字段一起在这里确认）
    author = (entry_fields.get('Author') or os.environ.get('DS_RULE_AUTHOR') or 'wr开发，wr评审')
    add('Author', author, bool(str(author).strip()),
        '表格 AI 列=是 → ai开发+wr评审' if 'ai开发' in str(author) else 'AI 列为否 → wr 自主开发/评审'
        if str(author).strip() else '不能为空')

    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--manifest', required=True)
    ap.add_argument('--selection', required=True)
    ap.add_argument('--rules', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--identifier-map', default='')
    ap.add_argument('--static', action='store_true', help='RuleXMLCLOB 额外跑静态校验（慢但更稳）')
    ap.add_argument('--nvd', default='', help='nvd-meta.json（Description/Name/Priority/POC 来源）')
    ap.add_argument('--zh', default='', help='zh-fields.json（AI 产出：{cve:{zh_name,zh_description}}）')
    args = ap.parse_args()

    mf = json.load(io.open(args.manifest, encoding='utf-8'))
    sel = json.load(io.open(args.selection, encoding='utf-8'))
    sel_map = {s['cve']: s for s in sel if s.get('cve')}
    idmap = json.load(io.open(args.identifier_map, encoding='utf-8')) if args.identifier_map and os.path.exists(args.identifier_map) else {}
    # NVD 元数据（Description/Name/Priority/POC 参考）
    nvd = {}
    if args.nvd and os.path.exists(args.nvd):
        nvd = json.load(io.open(args.nvd, encoding='utf-8-sig'))
    zhf = {}
    if args.zh and os.path.exists(args.zh):
        zhf = json.load(io.open(args.zh, encoding='utf-8-sig'))
    # 本地已复现的 POC 线索（表格没填 POC 链接时的回退）
    local_poc = {}
    try:
        for f in (os.path.join(HERE, '..', '..', 'rule_create', '分析文档', 'POC_SOURCES.md'),
                  str(ROOT / '漏洞复现知识库' / 'POC_SOURCES.md')):
            if os.path.exists(f):
                for line in io.open(f, encoding='utf-8', errors='ignore'):
                    for c in re.findall(r'(CVE-\d{4}-\d+)', line):
                        urls = re.findall(r'https?://\S+', line)
                        if urls and c not in local_poc:
                            local_poc[c.upper()] = urls[0].strip('`），,)')
    except Exception:
        pass
    os.makedirs(args.out, exist_ok=True)

    results, errors = [], 0
    used_ids = set()
    # 预先把台账里已占用的号排除（防止同一批里拿到相同号）
    try:
        led = json.load(io.open(LEDGER, encoding='utf-8'))
        used_ids |= {int(k) for k in (led.get('items') or {}) if str(k).isdigit()}
    except Exception:
        pass
    for r in mf.get('rows') or []:
        cve = r['cve']
        s = sel_map.get(cve)
        analyzed = bool(s and (s.get('rootcause') or s.get('adversarial')))

        rule_file = os.path.join(args.rules, f'{cve}.rulexml')
        if analyzed:
            if not os.path.exists(rule_file):
                results.append({'cve': cve, 'error': '勾选了分析但没有 rulexml', 'rows': []})
                errors += 1
                continue
            rulexml = io.open(rule_file, encoding='utf-8').read().strip()
            src = '分析后生成'
        elif r.get('rule_text'):
            rulexml = str(r['rule_text']).strip()
            src = '表格原有（原样使用）'
        elif os.path.exists(rule_file):
            rulexml = io.open(rule_file, encoding='utf-8').read().strip()
            src = '已有 rulexml'
        else:
            results.append({'cve': cve, 'error': '规则内容为空且未生成', 'rows': []})
            errors += 1
            continue

        ident = idmap.get(cve)
        if not ident:
            ident = pr.pick_identifier('')
            while int(ident) in used_ids:
                ident = int(ident) + 1
        used_ids.add(int(ident))
        idmap[cve] = ident

        # ---- 字段来源（用户口径 2026-11-25）----
        # Description/Name/Priority ← NVD；MSCache ← POC 链接（表格→本地→NVD）；Zh* ← 表格→生成
        nm = nvd.get(cve) or {}
        _zh = (zhf.get(cve) or {})
        name_en = (nm.get('name_en_nvd') or '').strip() or (_zh.get('en_name') or '').strip() \
            or derive_en_name(cve, (nm.get('description_en') or ''), nm.get('name_en_nvd') or '')
        name_zh = ((s or {}).get('name_zh') or '').strip() \
            or (_zh.get('zh_name') or '').strip() \
            or (nm.get('name_zh_tip') or '').strip() \
            or (nm.get('description_zh_nvd') or '').strip() \
            or derive_zh_name(cve, name_en, nm.get('description_en') or '')
        desc_en = (nm.get('description_en') or '').strip()
        desc_zh = (_zh.get('zh_description') or '').strip() \
            or (nm.get('description_zh_nvd') or '').strip() \
            or derive_zh_desc(cve, nm.get('description_en') or '')
        priority = str(nm.get('priority') or '3')   # NVD 无记录时按高危(3)兜底，需人工确认
        ms = (r.get('poc_url') or '').strip() or local_poc.get(cve, '') \
            or ((nm.get('poc_candidates') or [''])[0])
        ai_col = str(r.get('ai_col') or '').strip()
        author = 'ai开发，wr评审' if ai_col in ('是', 'yes', 'Y', 'y', 'true', '1') else 'wr开发，wr评审'

        name_en = clean_note(name_en)
        name_zh = clean_note(name_zh)
        desc_en = clean_note(desc_en)
        desc_zh = clean_note(desc_zh)
        entry = pr.build_entry(cve, ident, name_en, name_zh, rulexml,
                               cve_score=str(nm.get('cvss_score') or ''), ms=ms,
                               desc_en=desc_en, desc_zh=desc_zh,
                               priority=priority, author=author)
        # 从生成的条目里取字段值做校验（与实际写库完全一致）
        import xml.etree.ElementTree as ET
        node = ET.fromstring(entry)
        fields = {tag: (node.findtext(tag) or '') for tag in [
            'Identifier', 'Name', 'Description', 'Priority', 'RuleXMLCLOB',
            'MSCache', 'CVECacheClob', 'ZhName', 'ZhDescription', 'RuleRequirements']}

        # NEW_RULE_NEEDS_ANALYSIS：用户 2026-11-25 定——凡新写的规则都必须有根因分析 + 误报漏报分析
        if analyzed:
            miss = []
            if not os.path.exists(os.path.join(HERE, '..', '..', 'rule_create', '分析文档',
                                               f'{cve}_根因分析.md')) and \
               not any('根因' in str(p) for p in (s or {}).get('artifacts', [])):
                miss.append('根因分析')
            if not any(('误报漏报' in f) for f in [
                    os.path.basename(x) for x in
                    __import__('glob').glob(os.path.join(str(ROOT / 'rule_create' / '分析文档'), f'{cve}*'))]):
                miss.append('误报漏报分析')
            if miss:
                results.append({'cve': cve, 'error': '新规则缺少分析产物：' + '、'.join(miss), 'rows': []})
                errors += 1
                print('  ⚠ %s 缺少分析产物：%s' % (cve, '、'.join(miss)))
                continue

        rows = check_entry(cve, fields, rulexml, rule_file, args.static)
        bad = [x for x in rows if x[2] == '❌']
        if bad:
            errors += 1
        results.append({'cve': cve, 'identifier': ident, 'source': src, 'rows': rows,
                        'ok': not bad, 'badFields': [x[0] for x in bad]})

    # 输出 md
    now = datetime.datetime.now()
    md = [f'# 生成前字段预检 · {now:%Y-%m-%d %H:%M}', '',
          f'共 {len(results)} 条；**通过 {sum(1 for x in results if x.get("ok"))} 条 / 有问题 {errors} 条**', '',
          '> 确认无误后点「审批通过」才会继续生成 XML。有问题请驳回并把要改的字段写进备注。', '']
    for x in results:
        if x.get('error'):
            md += [f'## ❌ {x["cve"]}', f'- {x["error"]}', '']
            continue
        md += [f'## {"✅" if x["ok"] else "❌"} {x["cve"]}　（Identifier={x["identifier"]}，来源：{x["source"]}）', '',
               '| 字段 | 值 | 结论 | 说明 |', '|---|---|---|---|']
        for f, v, ok, msg in x['rows']:
            md.append(f'| {f} | `{str(v)[:80]}` | {ok} | {msg} |')
        md.append('')
    p_md = os.path.join(args.out, '字段预检.md')
    io.open(p_md, 'w', encoding='utf-8', newline='').write('\n'.join(md) + '\n')

    io.open(os.path.join(args.out, 'identifier-map.json'), 'w', encoding='utf-8').write(
        json.dumps(idmap, ensure_ascii=False, indent=2))

    io.open(os.path.join(args.out, '字段预检.json'), 'w', encoding='utf-8').write(
        json.dumps({'checkedAt': now.isoformat(timespec='seconds'), 'count': len(results),
                    'errors': errors, 'results': results}, ensure_ascii=False, indent=2))

    print(f'[预检] {len(results)} 条，通过 {sum(1 for x in results if x.get("ok"))}，有问题 {errors}')
    for x in results:
        if x.get('error'):
            print(f'  ✗ {x["cve"]}: {x["error"]}')
        elif x['ok']:
            print(f'  ✓ {x["cve"]} id={x["identifier"]}（9 字段全通过）')
        else:
            print(f'  ✗ {x["cve"]} 问题字段: {", ".join(x["badFields"])}')
    print(f'  表格：{p_md}')
    return 0 if errors == 0 else 2


if __name__ == '__main__':
    sys.exit(main())
