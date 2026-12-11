#!/usr/bin/env python3
"""拉 NVD 元数据（2026-11-25）

用途：为「生成前字段预检」提供 Description / Name / Priority / POC 链接等字段的来源。
字段口径（用户定）：
  Description  漏洞英文描述         ← NVD descriptions.en
  Name         漏洞英文名           ← NVD cisaVulnerabilityName（无则用产品+类型合成）
  Priority     严重等级 1-4，4=严重/极危 ← CVSS baseScore：≥9.0→4，7.0-8.9→3，4.0-6.9→2，<4→1
  MSCache      POC 链接             ← 表格 POC 链接 → 本地复现 POC → NVD 参考里的 POC
  ZhName       漏洞中文名           ← 表格 → 由英文名/描述生成
  ZhDescription 漏洞中文描述        ← 表格 → 中文摘要
  Author       AI 列=是 → "ai开发，wr评审"

用法：
  python dpi_nvd_meta.py --cve CVE-2026-126714 [--out dir] [--manifest m.json]
输出：nvd-meta.json（key=cve）
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import subprocess
import urllib.request
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[2]


try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

UA = {'User-Agent': 'mozilla/5.0 (dsh-rule-pipeline)'}
NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId='


def score_to_priority(score):
    """CVSS baseScore → 平台 Priority（4=严重/极危）"""
    try:
        s = float(score)
    except Exception:
        return 3, '无 CVSS 或解析失败，按高危(3)兜底'
    if s >= 9.0:
        return 4, f'CVSS {s} ≥ 9.0 → 4（严重/极危）'
    if s >= 7.0:
        return 3, f'CVSS {s} 7.0-8.9 → 3（高危）'
    if s >= 4.0:
        return 2, f'CVSS {s} 4.0-6.9 → 2（中危）'
    return 1, f'CVSS {s} < 4.0 → 1（低危）'


CACHE_DIR = str(ROOT / 'rule_create' / 'state' / 'nvd-cache')


def _cache_path(cve):
    os.makedirs(CACHE_DIR, exist_ok=True)
    return os.path.join(CACHE_DIR, cve + '.json')


def fetch(cve, use_cache=True):
    # 带本地缓存（7 天）+ 429 退避重试，避免 NVD 限流（约 5 次/30 秒）
    import time
    cp = _cache_path(cve)
    if use_cache and os.path.exists(cp):
        if time.time() - os.path.getmtime(cp) < 7 * 86400:
            return json.load(io.open(cp, encoding='utf-8'))
    last = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(NVD + cve, headers=UA)
            with urllib.request.urlopen(req, timeout=30) as r:
                j = json.loads(r.read().decode())
            io.open(cp, 'w', encoding='utf-8', newline='').write(json.dumps(j, ensure_ascii=False))
            return j
        except Exception as e:
            last = e
            if '429' in str(e) or 'Too Many' in str(e):
                time.sleep(7 * (attempt + 1))
                continue
            break
    raise last


# ============ TIP 情报（第二回退源，2026-11-25 用户定：表格 → NVD → TIP）============
TIP_BASE = 'https://api.tip.asiainfo-sec.com/ti_platform/api/v1/vuln/query'
TIP_KEY_DEFAULT = '47f0d5ce-f83a-4bc8-a83a-30094fece3bc'


def tip_raw(cve):
    key = os.environ.get('TIP_API_KEY') or TIP_KEY_DEFAULT
    cmd = ['curl.exe', '-sS', '-m', '30',
           '-H', 'X-API-KEY: ' + key, '-H', 'Accept: application/json',
           TIP_BASE + '?id=' + cve]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8',
                           errors='replace', timeout=40)
        j = json.loads((p.stdout or '').strip() or '{}')
        d = j.get('data')
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def tip_of(cve):
    d = tip_raw(cve)
    if not d:
        return {}
    score = None
    for k in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV2'):
        v = d.get(k) or {}
        if isinstance(v, dict) and v.get('baseScore'):
            score = v.get('baseScore')
            break
    pri, _why = score_to_priority(score)
    pocs = []
    for f in ('pocs', 'reference_list', 'reference_link'):
        v = d.get(f)
        if isinstance(v, list):
            for it in v:
                u = it.get('url') if isinstance(it, dict) else str(it)
                if u and str(u).startswith('http'):
                    pocs.append(str(u))
        elif isinstance(v, str) and v.startswith('http'):
            pocs.append(v)
    return {
        'found': True,
        'name_zh': (d.get('name') or '').strip(),
        'description_en': (d.get('description') or '').strip(),
        'category_zh': (d.get('category') or '').strip(),
        'cvss_score': score,
        'cvss_severity': ((d.get('cvssMetricV40') or {}).get('baseSeverity') or '').strip(),
        'priority': pri,
        'priority_reason': 'TIP CVSS %s → %d' % (score, pri),
        'poc_candidates': list(dict.fromkeys(pocs))[:6],
        'risk': d.get('risk'),
        'in_the_wild': d.get('in_the_wild'),
        'poc_exists': d.get('poc_exists'),
        'affected_versions': d.get('affected_versions') or [],
    }


def meta_of(cve):
    out = {'cve': cve, 'found': False}
    try:
        j = fetch(cve)
    except Exception as e:
        out['error'] = str(e)[:120]
        return out
    vs = j.get('vulnerabilities') or []
    if not vs:
        out['error'] = 'NVD 无记录'
        t = tip_of(cve)
        if t:
            out.update({'found': True, 'source': 'TIP'})
            out['description_en'] = t.get('description_en', '')
            out['name_en_nvd'] = ''
            out['cvss_score'] = t.get('cvss_score')
            out['cvss_severity'] = t.get('cvss_severity', '')
            out['priority'] = t.get('priority', 3)
            out['priority_reason'] = t.get('priority_reason', '')
            out['poc_candidates'] = t.get('poc_candidates', [])
            out['tip'] = t
        return out
    c = vs[0]['cve']
    descs = {d['lang']: d['value'] for d in c.get('descriptions', [])}
    out['found'] = True
    out['description_en'] = re.sub(r'\s+', ' ', descs.get('en', '')).strip()
    out['description_zh_nvd'] = descs.get('zh') or descs.get('zh-cn') or ''
    score, sev = None, ''
    m = c.get('metrics') or {}
    for k in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        if m.get(k):
            cd = m[k][0].get('cvssData') or {}
            score = cd.get('baseScore')
            sev = cd.get('baseSeverity') or m[k][0].get('baseSeverity') or ''
            out['cvss_source'] = k
            break
    out['cvss_score'] = score
    out['cvss_severity'] = sev
    pri, why = score_to_priority(score)
    out['priority'] = pri
    out['priority_reason'] = why
    out['name_en_nvd'] = c.get('cisaVulnerabilityName') or ''
    refs = [r.get('url', '') for r in c.get('references', [])]
    out['references'] = refs[:12]
    out['poc_candidates'] = [u for u in refs
                             if re.search(r'(poc|exploit|exp\b|github|advisory)', u, re.I)][:6]
    t = tip_of(cve)
    if t:
        out['tip'] = t
        out['name_zh_tip'] = t.get('name_zh', '')
        if not out.get('cvss_score') and t.get('cvss_score'):
            out['cvss_score'] = t['cvss_score']
            out['priority'] = t.get('priority', out.get('priority', 3))
            out['priority_reason'] = t.get('priority_reason', '')
    out['published'] = c.get('published', '')
    out['lastModified'] = c.get('lastModified', '')
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--cve', action='append', default=[])
    ap.add_argument('--manifest', default='')
    ap.add_argument('--out', default='')
    args = ap.parse_args()

    cves = list(args.cve)
    if args.manifest and os.path.exists(args.manifest):
        mf = json.load(io.open(args.manifest, encoding='utf-8-sig'))
        cves += [r['cve'] for r in (mf.get('rows') or [])]
    cves = list(dict.fromkeys([c.upper() for c in cves if c]))
    if not cves:
        print('没有 CVE 可查')
        return 2

    res = {}
    for c in cves:
        r = meta_of(c)
        res[c] = r
        if r['found']:
            print('[NVD] %-20s CVSS=%-4s 严重度=%-8s → Priority=%d' %
                  (c, r.get('cvss_score'), r.get('cvss_severity') or '-', r['priority']))
            print('       描述: %s' % (r.get('description_en') or '')[:90])
        else:
            print('[NVD] %-20s 未获取：%s' % (c, r.get('error')))

    if args.out:
        os.makedirs(args.out, exist_ok=True)
        p = os.path.join(args.out, 'nvd-meta.json')
        io.open(p, 'w', encoding='utf-8', newline='').write(json.dumps(res, ensure_ascii=False, indent=2))
        print('已写:', p)
    return 0


if __name__ == '__main__':
    sys.exit(main())
