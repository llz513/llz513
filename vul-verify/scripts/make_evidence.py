import sys
import html
import os

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# 证据合成器（模板）：把复现控制台日志 + 命中响应渲染成一张可截图的证据页。
# 用法：在归档目录（含 exploit_run2.log 与 rce_response_guided.html）下执行，
#       再用无头浏览器截图 evidence.html。路径均相对当前工作目录。
WORK = os.getcwd()

console = open(os.path.join(WORK, "exploit_run2.log"), encoding="utf-8", errors="replace").read()
response = open(os.path.join(WORK, "rce_response_guided.html"), encoding="utf-8", errors="replace").read()

page = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<style>
body { font-family: Consolas, monospace; background:#0d1117; color:#c9d1d9; margin:0; padding:24px; }
.term { background:#010409; border:1px solid #30363d; border-radius:6px; padding:16px; white-space:pre-wrap; font-size:13px; line-height:1.5; }
.hit  { color:#3fb950; font-weight:bold; }
.hdr  { color:#58a6ff; }
.pageframe { background:#fff; color:#111; border:2px solid #3fb950; border-radius:6px; margin-top:20px; padding:12px; font-family:Consolas,monospace; font-size:15px; }
.pageframe span { color:#111 !important; font-weight:bold; }
.label { color:#8b949e; font-size:12px; margin:18px 0 6px; }
h1 { font-size:18px; color:#f0883e; }
</style></head><body>
<h1>CVE-2026-83542 Apache OFBiz 未认证 RCE 复现成功 - 192.168.70.132:8443 (OFBiz 24.09.07)</h1>
<div class="label">[1] 攻击控制台输出（盲扫模式，fd 自动发现命中）</div>
<div class="term">__CONSOLE__</div>
<div class="label">[2] HTTP 200 响应页面实际渲染（命令输出内嵌于页面 span）</div>
<div class="pageframe">__RESPONSE__</div>
</body></html>"""

esc = html.escape(console).replace("RESULT: VULNERABLE", '<span class="hit">RESULT: VULNERABLE</span>')
esc = esc.replace("[+]", '<span class="hit">[+]</span>')
esc = esc.replace("CVE-2026-83542-RCE-OUTPUT", '<span class="hit">CVE-2026-83542-RCE-OUTPUT</span>')
page = page.replace("__CONSOLE__", esc)
page = page.replace("__RESPONSE__", response)
open(os.path.join(WORK, "evidence.html"), "w", encoding="utf-8").write(page)
print("evidence.html written")
