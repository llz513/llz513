# -*- coding: utf-8 -*-
r"""代码脱敏打包：复制 → 排除 → 替换 → 二次审计

用法：
    python sanitize_export.py            # 生成脱敏副本到 E:\AI\tmp\upload-src
    python sanitize_export.py --audit    # 只审计，不复制

安全约束：
    - 绝不修改源目录 launcher 原位置
    - 所有替换在副本上进行
    - 替换前打印命中统计，替换后二次审计
"""
import os
import re
import shutil
import sys

sys.stdout.reconfigure(encoding='utf-8')

SRC = r'E:\AI-应急响应\launcher'
DST = r'E:\AI\tmp\upload-src'

# ── 排除规则 ──────────────────────────────────────────────────────
EXCLUDE_DIRS = {'node_modules', '.git', 'state', 'eval', 'tmp', '_tmp',
                '_test', '_patch', 'queue', 'static', '.playwright-mcp'}
EXCLUDE_FILE_PATTERNS = [
    r'\.png$', r'\.jpg$', r'\.jpeg$', r'\.gif$', r'\.ico$',
    r'\.bak-.*$', r'\.log$', r'\.pyc$', r'^\.env$',
    r'^package-lock\.json$', r'^\.DS_Store$', r'^Thumbs\.db$',
]

# ── 替换规则（顺序敏感：长的先替换）──────────────────────────────
IP_MAP = {
    '10.22.16.83': '192.0.2.10',
    '10.22.16.81': '192.0.2.11',
    '10.22.16.76': '192.0.2.12',
    '10.22.16.80': '192.0.2.13',
}

RULES = [
    # 1) 飞书 base/table token（已知前缀 + 长串）
    (r'\b(?:Y0qEb|OSMDb|LFMHw|KUoHd)[A-Za-z0-9]{10,}\b', 'REPLACE_BASE_TOKEN'),
    # 2) 飞书 ID
    (r'\bou_[a-f0-9]{32}\b', 'ou_REPLACE_ME'),
    (r'\boc_[a-f0-9]{32}\b', 'oc_REPLACE_ME'),
    (r'\bon_[a-f0-9]{32}\b', 'on_REPLACE_ME'),
    # 3) LLM apiKey
    (r'sk-[A-Za-z0-9\-_]{20,}', 'sk-REPLACE_ME'),
    # 4) 结构化配置里的 key/secret/password（保留 JSON 结构）
    (r'("(?:apiKey|api_key|appSecret|app_secret|secret)"\s*:\s*)"[^"]{6,}"',
     r'\1"REPLACE_ME"'),
    (r'("(?:password|passwd|pwd)"\s*:\s*)"[^"]{3,}"', r'\1"REPLACE_ME"'),
    # 5) 代码里硬编码的 password 变量
    (r'((?:password|passwd|pwd)\s*=\s*)[\'"][^\'"]{4,}[\'"]', r'\1"REPLACE_ME"'),
    # 6) 已知弱口令
    (r'1qaz@WSX', 'REPLACE_ME'),
    # 7) Bearer token
    (r'Bearer\s+[A-Za-z0-9\-_.]{20,}', 'Bearer REPLACE_ME'),
    # 8) 内网域名
    (r'\b[a-z0-9\-]+\.asiainfo-sec\.com\b', 'llm.example.com'),
    (r'\b[a-z0-9\-]+\.asiainfo\.com\.cn\b', 'svc.example.com'),
    (r'\b[a-z0-9\-]+\.asiainfo\.com\b', 'svc.example.org'),
    # 9) 邮箱（含 -sec 变体）
    (r'[A-Za-z0-9._%+-]+@asiainfo(?:-sec)?\.(?:com|cn|com\.cn)', 'user@example.com'),
    # 10) 内部规则号 4000xxx → 9999xxx
    (r'\b4000(\d{3})\b', r'9999\1'),
]


def excluded(name, is_dir):
    if is_dir:
        return name in EXCLUDE_DIRS
    return any(re.search(p, name, re.I) for p in EXCLUDE_FILE_PATTERNS)


def copy_tree():
    if os.path.exists(DST):
        print('清空旧副本:', DST)
        shutil.rmtree(DST, ignore_errors=True)
    n_dir = n_file = 0
    for dirpath, dirnames, filenames in os.walk(SRC):
        dirnames[:] = [d for d in dirnames if not excluded(d, True)]
        rel = os.path.relpath(dirpath, SRC)
        out_dir = DST if rel == '.' else os.path.join(DST, rel)
        os.makedirs(out_dir, exist_ok=True)
        n_dir += 1
        for fn in filenames:
            if excluded(fn, False):
                continue
            try:
                shutil.copy2(os.path.join(dirpath, fn), os.path.join(out_dir, fn))
                n_file += 1
            except Exception as e:
                print('  跳过 %s: %s' % (fn, str(e)[:50]))
    print('复制完成: %d 个目录 / %d 个文件 → %s' % (n_dir, n_file, DST))
    return n_file


TEXT_EXT = {'.mjs', '.js', '.py', '.json', '.md', '.html', '.css', '.cmd',
            '.ps1', '.vbs', '.yml', '.yaml', '.txt', '.example'}


def substitute():
    stat = {}
    changed = []
    for dirpath, _, filenames in os.walk(DST):
        for fn in filenames:
            if os.path.splitext(fn)[1].lower() not in TEXT_EXT:
                continue
            fp = os.path.join(dirpath, fn)
            try:
                txt = open(fp, encoding='utf-8').read()
            except Exception:
                continue
            orig = txt
            # 先做 IP 映射（精确匹配）
            for old, new in IP_MAP.items():
                if old in txt:
                    c = txt.count(old)
                    txt = txt.replace(old, new)
                    stat['内网IP(指定)'] = stat.get('内网IP(指定)', 0) + c
            # 其余内网 IP 统一映射
            def ip_repl(m):
                stat['内网IP(其他)'] = stat.get('内网IP(其他)', 0) + 1
                return '192.0.2.%d' % (200 + (hash(m.group(0)) % 40))
            txt = re.sub(r'\b(?:10|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b',
                         ip_repl, txt)
            txt = re.sub(r'\b192\.168\.\d{1,3}\.\d{1,3}\b', ip_repl, txt)
            # 应用规则表
            for pat, repl in RULES:
                try:
                    txt, n = re.subn(pat, repl, txt)
                except re.error:
                    continue
                if n:
                    key = pat[:34]
                    stat[key] = stat.get(key, 0) + n
            if txt != orig:
                open(fp, 'w', encoding='utf-8', newline='').write(txt)
                changed.append(os.path.relpath(fp, DST))
    return stat, changed


# ── 二次审计 ──────────────────────────────────────────────────────
AUDIT = [
    ('LLM apiKey', r'sk-[A-Za-z0-9\-_]{20,}'),
    ('飞书 token', r'\b(?:Y0qEb|OSMDb|LFMHw|KUoHd)[A-Za-z0-9]{10,}\b'),
    ('飞书 ID', r'\b(?:ou|oc|on)_[a-f0-9]{32}\b'),
    ('内网 IP', r'\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b'),
    ('内网域名', r'asiainfo(?:-sec)?\.(?:com|com\.cn)'),
    ('弱口令', r'1qaz@WSX'),
    ('邮箱', r'[A-Za-z0-9._%+-]+@asiainfo(?:-sec)?\.(?:com|cn)'),
]


def audit(base=DST):
    print()
    print('=' * 70)
    print('二次审计：', base)
    print('=' * 70)
    total_bad = 0
    for name, pat in AUDIT:
        cnt = 0
        files = []
        for dirpath, _, filenames in os.walk(base):
            for fn in filenames:
                if os.path.splitext(fn)[1].lower() not in TEXT_EXT:
                    continue
                fp = os.path.join(dirpath, fn)
                try:
                    txt = open(fp, encoding='utf-8', errors='ignore').read()
                except Exception:
                    continue
                m = re.findall(pat, txt)
                if m:
                    cnt += len(m)
                    files.append(os.path.relpath(fp, base))
        status = '✓ 通过' if cnt == 0 else '✗ 残留 %d 处' % cnt
        print('  %-12s %s' % (name, status))
        if cnt:
            total_bad += cnt
            for f in files[:4]:
                print('        %s' % f)
    print()
    if total_bad == 0:
        print('✓ 审计通过，可以提交')
    else:
        print('✗ 仍有 %d 处残留，请检查上面的文件' % total_bad)
    return total_bad


if __name__ == '__main__':
    if '--audit' in sys.argv:
        audit()
        sys.exit(0)

    print('源目录:', SRC)
    print('目标  :', DST)
    print()
    copy_tree()
    print()
    stat, changed = substitute()
    print('=' * 70)
    print('替换统计')
    print('=' * 70)
    for k, v in sorted(stat.items(), key=lambda x: -x[1])[:12]:
        print('  %-40s %4d 处' % (k, v))
    print()
    print('改动文件 %d 个:' % len(changed))
    for f in changed[:20]:
        print('  ', f)
    if len(changed) > 20:
        print('   ... 另有 %d 个' % (len(changed) - 20))

    bad = audit()
    print()
    print('下一步：')
    print('  cd %s' % DST)
    print('  git init && git add -A && git commit -m "AI 驱动漏洞应急响应系统（脱敏版）"')
    sys.exit(1 if bad else 0)
