import json, sys, re
# 2026-12-11：项目根按本文件位置推导（不再写死盘符，整套目录可搬移）
from pathlib import Path as _Path
ROOT = _Path(__file__).resolve().parents[3]

sys.stdout.reconfigure(encoding='utf-8', errors='replace')

STATE = str(ROOT / 'skills' / 'daily-vuln-brief' / 'state')


def load_csv_text(path):
    d = json.load(open(path, encoding='utf-8-sig'))
    data = d.get('data') or d
    for k in ('annotated_csv', 'csv', 'text', 'content'):
        if isinstance(data, dict) and k in data:
            return data[k]
    return json.dumps(data, ensure_ascii=False)[:300]


def ids_from(path):
    txt = load_csv_text(path)
    out = set()
    for m in re.findall(r'(?:CVE-\d{4}-\d{4,7}|SDVD-\d{3}-\d{3,4}|CNVD-\d{4}-\d{4,6}|CNNVD-\d{6,})', txt):
        out.add(m)
    return out, txt


CUSTOM, t1 = ids_from(STATE + r'\cov-custom.json')
TREND, t2 = ids_from(STATE + r'\cov-trend.json')
SCAN, t3 = ids_from(STATE + r'\cov-scan.json')
print('dpi自定义 CVE数:', len(CUSTOM))
print('dpi趋势   CVE数:', len(TREND))
print('漏洞扫描  编号数:', len(SCAN))

CAND = """CVE-2026-76466 CVE-2025-42884 CVE-2026-123890 CVE-2026-129448""".split()

print('\n--- 规则覆盖（三表比对）---')
for c in CAND:
    d = '自定义' if c in CUSTOM else ''
    t = '趋势' if c in TREND else ''
    s = '扫描' if c in SCAN else ''
    tag = ' '.join(x for x in (d, t, s) if x) or '未覆盖'
    print(f'{c:20s} {tag}')
