import os
import subprocess, sys, json
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

CMD = os.path.expandvars(r'%APPDATA%\npm\lark-cli.cmd')
OPEN_ID = 'ou_8a43285a73773ef12f8d936febe6f569'

text = """【今日关注漏洞 · 2026-11-20】
1. CVE-2026-129289 PHP-FPM FastCGI 请求走私 RCE（严重·未覆盖）→ 优先走应急
2. CVE-2026-126714 PHP Session 文件部分覆盖→反序列化 RCE（高危·未覆盖）
3. CVE-2026-129474 / 129496 PHP 8.5 双 UAF→RCE（高危·均未覆盖）
4. CVE-2026-115560 PHP Session 序列化不一致 RCE（已覆盖：趋势 1012754 / 26-065.dsru / 2026.10.23，验证即可）
5. CVE-2026-121810 NGINX HTTP/3 上游代理 UAF（未覆盖·QUIC 加密 DPI 不可写、扫描可增补，并入 123633/123007 批次）
· KEV 今日零新增；TIP 周报接口 403 已降级；EPSS 已补 40 条
· 待编号观察：Ruby 堆溢出 RCE / Ruby 大小写转换溢出 / Vite 虚拟模块 RCE（11-19）
· 明确不做：D-Link CVE-2024-10914（EPSS 0.975 但属固件设备）
完整报告：E:\\AI-应急响应\\每日漏洞巡检\\daily-brief\\2026-11-20.md
需要动手回「应急 <编号>」"""

r = subprocess.run([CMD, 'im', '+messages-send', '--as', 'bot',
                    '--user-id', OPEN_ID, '--text', text],
                   capture_output=True, text=True, encoding='utf-8', errors='replace')
print('OUT', (r.stdout or '')[:600])
print('ERR', (r.stderr or '')[:400])

try:
    d = json.loads(r.stdout)
    print('msg_id=', (d.get('data') or {}).get('message_id'))
except Exception:
    pass
