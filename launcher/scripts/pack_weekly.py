#!/usr/bin/env python3
"""生成发版文件（每周发版规则文件 口径，2026-11-25）

输出到 E:\\AI-应急响应\\rule_create\\每周发版规则文件：
  1) <CVE>.attack.pcap                      攻击包
  2) dpi_vul_<批号>_<组件>.xml              单条规则源文件（注释头 + 规则正文）
  3) Intrusion_Prevention_Rules.xml         合并导出（DSM 可直接导入，字段与预检一致）

字段口径（与「生成前字段预检」一致）：
  Name/Description/ZhName/ZhDescription/MSCache/CVECacheClob/Priority/CvssScore
  来源优先级：表格 → NVD → TIP；Priority∈1..4（4=严重/极危），CVECacheClob 用英文逗号

用法：
  python pack_weekly.py --task <任务目录> [--batch 202600245] [--out <目录>]
"""
from __future__ import annotations

import argparse
import base64
import datetime
import io
import json
import os
import re
import shutil
import uuid
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


OUT_DEFAULT = str(ROOT / 'rule_create' / '每周发版规则文件')
# 用户定（2026-11-25）：Priority 固定 2；Severity 才是严重等级（4=严重/极危）；中文名统一以 wr_ 开头
PRIORITY_FIXED = '2'
ZH_PREFIX = 'wr_'


def severity_of(score):
    try:
        v = float(score)
    except Exception:
        return '3'
    if v >= 9.0:
        return '4'
    if v >= 7.0:
        return '3'
    if v >= 4.0:
        return '2'
    return '1'
TEMPLATE = str(ROOT / 'rule_create' / '分析文档' / 'templates' / 'dsm-export-template.xml')

# CVE → (批号后缀, 组件名)  用于 dpi_vul_*.xml 文件名
COMPONENT = {
    'CVE-2026-131914': 'Idunno',
    'CVE-2026-129242': 'GeoServer',
    'CVE-2026-133968': 'MONAILabel',
    'CVE-2026-129448': 'ApacheRoller',
    'CVE-2026-126714': 'PHP',
    'CVE-2026-76850': 'LMDeploy',
}

COMMENT_TMPL = '''<!--
rule_name: "{rule_name}"
author: "{author}"
date: "{date}"
confidence: "{confidence}"
poc: "{poc}"
requirements: "{requirements}"
cvelist: "{cvelist}"
Remark: ""
-->

'''


def esc(t):
    return (str(t or '').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;'))


def build_entry(f, payload_id):
    cves = f['cves']
    blob = base64.b64encode(f['rule'].replace('\n', '\r\n').encode('utf-8')).decode()
    return f'''    <PayloadFilter2 id="{payload_id}">
      <TBUID>{f['tbuid']}</TBUID>
      <Identifier>{f['identifier']}</Identifier>
      <Version>0</Version>
      <Name>{esc(f['name'])}</Name>
      <Description>{esc(f['desc_en'])}</Description>
      <Priority>{PRIORITY_FIXED}</Priority>
      <ConnectionTypeID>533</ConnectionTypeID>
      <ScheduleID isNull="true"/>
      <DisableLog>false</DisableLog>
      <LogPacketDrop>true</LogPacketDrop>
      <LogPacketModify>true</LogPacketModify>
      <IncludePacketData>false</IncludePacketData>
      <RuleXML/>
      <Severity>{f['severity']}</Severity>
      <Issued>{f['issued']}</Issued>
      <Mode>1</Mode>
      <MinimumAgentVersion/>
      <UserEdited>true</UserEdited>
      <LogFirstPduTimeout>300</LogFirstPduTimeout>
      <RequiresConfiguration>false</RequiresConfiguration>
      <RequiresTBUIDs/>
      <CVECache>{esc(','.join(cves))}</CVECache>
      <Alert>false</Alert>
      <DependedOn>false</DependedOn>
      <RecommendationsMode>-1</RecommendationsMode>
      <CvssScore>{f['cvss']}</CvssScore>
      <RuleXMLCLOB>{blob}</RuleXMLCLOB>
      <DebugMode>false</DebugMode>
      <RuleContextID isNull="true"/>
      <MSCache>{esc(f['ms'])}</MSCache>
      <CVECacheClob>{esc(','.join(cves))}</CVECacheClob>
      <ZhName>{esc(ZH_PREFIX + f['name_zh'])}</ZhName>
      <ZhDescription>{esc(f['desc_zh'])}</ZhDescription>
      <RuleDate>{f['date']}</RuleDate>
      <RuleRequirements>{esc(f['requirements'])}</RuleRequirements>
    </PayloadFilter2>
'''


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--task', required=True)
    ap.add_argument('--batch', default='')
    ap.add_argument('--out', default=OUT_DEFAULT)
    args = ap.parse_args()

    task = args.task
    os.makedirs(args.out, exist_ok=True)
    mf = json.load(io.open(os.path.join(task, 'artifacts', '01-rel_fetch', 'batch-manifest.json'), encoding='utf-8-sig'))
    nvd = json.load(io.open(os.path.join(task, 'artifacts', '02-nvd', 'nvd-meta.json'), encoding='utf-8-sig'))
    zh = json.load(io.open(os.path.join(task, 'artifacts', '03-precheck', 'zh-fields.json'), encoding='utf-8-sig'))
    ids = json.load(io.open(os.path.join(task, 'artifacts', '03-precheck', 'identifier-map.json'), encoding='utf-8-sig'))
    cov = {}
    cp = str(ROOT / 'rule_create' / 'state' / 'cve-coverage.json')
    if os.path.exists(cp):
        cov = json.load(io.open(cp, encoding='utf-8-sig'))

    batch = args.batch or datetime.datetime.now().strftime('2026%j')
    date = datetime.datetime.now().strftime('%Y-%m-%d')
    entries, made = [], []

    for r in mf['rows']:
        cve = r['cve']
        short = cve.replace('CVE-', '')
        rule_path = os.path.join(task, 'artifacts', '_rulexml', cve + '.rulexml')
        if not os.path.exists(rule_path):
            print('[skip] 无规则:', cve); continue
        rule = io.open(rule_path, encoding='utf-8').read().strip()
        z, nm = zh.get(cve) or {}, nvd.get(cve) or {}
        pcap = r.get('pcapPath') or ''
        if not pcap or not os.path.exists(pcap):
            for c in (os.path.join(task, 'artifacts', f'05-pcap_{short}', 'attack.pcap'),
                      os.path.join(task, 'artifacts', f'15-pcap_{short}', 'attack.pcap')):
                if os.path.exists(c):
                    pcap = c; break

        f = {
            'identifier': str(ids.get(cve, '')),
            'name': (z.get('en_name') or cve),   # Name=英文（用户定：英文不带 wr_）
            'desc_en': nm.get('description_en') or '',
            'name_zh': z.get('zh_name') or '',
            'desc_zh': z.get('zh_description') or '',
            'ms': (r.get('poc_url') or '') or ((nm.get('poc_candidates') or [''])[0]),
            'priority': PRIORITY_FIXED,
            'severity': severity_of(nm.get('cvss_score')),
            'cvss': str(nm.get('cvss_score') or ''),
            'cves': cov.get(cve, {}).get('covered') or [cve],
            'rule': rule,
            'date': date,
            'requirements': ('2026-AI漏洞专项常规增补' if cve == 'CVE-2026-76850'
                           else (r.get('requirements') or '2026-应急漏洞增补')),
            'tbuid': str(uuid.uuid5(uuid.NAMESPACE_URL, cve)),
            'issued': int(datetime.datetime.now().timestamp() * 1000),
            'author': 'ai开发，wr评审' if str(r.get('ai_col') or '') in ('是', 'yes', 'true', '1') else 'wr',
        }
        entries.append(f)

        # 2) 单条 dpi_vul_*.xml
        comp = COMPONENT.get(cve, cve.split('-')[-1])
        vul_name = f'dpi_vul_{batch}_{comp}.xml'
        comment = COMMENT_TMPL.format(
            rule_name=f['name_zh'], author=f['author'], date=date, confidence='5/5',
            poc=f['ms'], requirements=f['requirements'], cvelist=','.join(f['cves']),
            remark='')
        p1 = os.path.join(args.out, vul_name)
        io.open(p1, 'w', encoding='utf-8', newline='').write(comment + rule + '\n')
        made.append(p1)

        # 2.1) 平台导入用单条 XML：<CVE>.xml（Export/PayloadFilter2s 一条 + 引用块）
        tpl_one = io.open(TEMPLATE, encoding='utf-8-sig').read()
        mo = re.search(r'(<PayloadFilter2s>)(.*?)(</PayloadFilter2s>)', tpl_one, re.S)
        one_body = build_entry(f, 1)
        one = tpl_one[:mo.start(2)] + '\n' + one_body + '  ' + tpl_one[mo.end(2):]
        one = re.sub(r'date="[^"]*"', 'date="%s"' % datetime.datetime.now().strftime('%Y-%m-%d %H:%M'), one, count=1)
        p_imp = os.path.join(args.out, cve + '.xml')
        io.open(p_imp, 'w', encoding='utf-8', newline='').write(one)
        made.append(p_imp)

        # 1) pcap
        if pcap:
            p2 = os.path.join(args.out, cve + '.attack.pcap')
            shutil.copy2(pcap, p2)
            made.append(p2)

    # 3) 合并 Intrusion_Prevention_Rules.xml（用模板保留引用块）
    body = ''.join(build_entry(f, 1 + i) for i, f in enumerate(entries))
    tpl = io.open(TEMPLATE, encoding='utf-8-sig').read()
    m = re.search(r'(<PayloadFilter2s>)(.*?)(</PayloadFilter2s>)', tpl, re.S)
    merged = tpl[:m.start(2)] + '\n' + body + '  ' + tpl[m.end(2):]
    merged = re.sub(r'date="[^"]*"', 'date="%s"' % datetime.datetime.now().strftime('%Y-%m-%d %H:%M'), merged, count=1)
    p3 = os.path.join(args.out, 'Intrusion_Prevention_Rules.xml')
    io.open(p3, 'w', encoding='utf-8', newline='').write(merged)
    made.append(p3)

    print('[done] 生成 %d 个文件 →' % len(made), args.out)
    for p in made:
        print('  %-46s %8d' % (os.path.basename(p), os.path.getsize(p)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
