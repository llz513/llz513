#!/usr/bin/env python3
# 迷你 DPI 规则验证器：实现示例格式的子集（offset/state/distmax/|hex|/nocase/实体转义）
# 用真实解密流量 + 负样本验证 CVE-2026-83542 三条规则
import re, sys, html, os

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

def parse_pat(pat):
    # XML 实体反转义，再按 |hex| 块转成字节串
    pat = html.unescape(pat)
    out = bytearray()
    i = 0
    while i < len(pat):
        if pat[i] == "|":
            j = pat.index("|", i + 1)
            out += bytes(int(x, 16) for x in pat[i + 1:j].split())
            i = j + 1
        else:
            out += pat[i].encode()
            i += 1
    return bytes(out)

def load_rules(path):
    rules = []
    src = open(path, encoding="utf-8").read()
    src = re.sub(r"<!--.*?-->", "", src, flags=re.S)
    for m in re.finditer(r"<(rule|fwd|bwd)\s+pat=\"([^\"]*)\"([^>]*)>(.*?)</\1>", src, re.S):
        tag, pat, attrs, action = m.groups()
        rules.append({
            "dir": tag, "pat": parse_pat(pat),
            "offset": int(re.search(r'offset="(\d+)"', attrs).group(1)) if re.search(r'offset="(\d+)"', attrs) else None,
            "state": int(re.search(r'state="(\d+)"', attrs).group(1)) if re.search(r'state="(\d+)"', attrs) else None,
            "distmax": int(re.search(r'distmax="(\d+)"', attrs).group(1)) if re.search(r'distmax="(\d+)"', attrs) else None,
            "action": action.strip(),
        })
    return rules

def simulate(rules, data, direction="fwd"):
    if isinstance(data, str):
        data = data.encode("latin-1")
    data = data.lower()
    state = 0
    last_end = None
    fired = []
    for r in rules:
        if r["dir"] == "bwd" and direction != "bwd":
            continue
        if r["dir"] != "bwd" and direction == "bwd":
            continue
        if r["state"] is not None and r["state"] != state:
            continue
        pat = r["pat"].lower()
        start = r["offset"] if r["offset"] is not None else 0
        pos = start
        found = -1
        while True:
            idx = data.find(pat, pos)
            if idx < 0:
                break
            if r["distmax"] is None or last_end is None or (idx - last_end) <= r["distmax"]:
                found = idx
                break
            pos = idx + 1
        if found < 0:
            continue
        last_end = found + len(pat)
        act = r["action"]
        if "stateset" in act:
            state = int(re.search(r"stateset\s+(\d+)", act).group(1))
        if "drop" in act:
            fired.append("DROP")
            break
        if "log" in act:
            fired.append("LOG")
            if "stateset 0" in act:
                state = 0
    return fired

BASE = os.path.dirname(os.path.abspath(__file__))
R210 = load_rules(os.path.join(BASE, "dpi_vul_202600210_Apache_OFBiz.txt"))
R211 = load_rules(os.path.join(BASE, "dpi_vul_202600211_Apache_OFBiz.txt"))
R212 = load_rules(os.path.join(BASE, "dpi_vul_202600212_Apache_OFBiz.txt"))

# ---- 正样本：解密后的真实攻击包 ----
carrier = ("POST /sfa/control/editPortalPageColumnWidth HTTP/1.1\r\n"
           "Accept-Encoding: identity\r\nHost: 127.0.0.1:8443\r\n"
           "Content-Type: application/json\r\nContent-Length: 57\r\n\r\n"
           '{"mainDecoratorLocation":"file:/proc/thread-self/fd/791"}')

staging = ("POST /sfa/control/main HTTP/1.1\r\nHost: 127.0.0.1:8443\r\n"
           "Content-Type: multipart/form-data; boundary=----x\r\n"
           "Content-Length: 9200159\r\n\r\n"
           '------x\r\nContent-Disposition: form-data; name="uploadFile"; filename="evil.txt"\r\n\r\n'
           '<?xml version="1.0"?><screens><screen name="main-decorator"><section><actions>'
           '<set field="rce" value="${groovy:new ProcessBuilder(\'sh\',\'-c\',\'id\').start().getText()}"/>'
           "</actions></section></screen><!--" + "A" * 2000 + "--></screens>")

staging_ent = staging.replace("${groovy:", "&#36;{groovy:")

response = ("HTTP/1.1 200 \r\nContent-Type: text/html;charset=UTF-8\r\n\r\n"
            "<!DOCTYPE html>\n<!-- Begin section widgetcomponent://common/widget/PortalPageScreens.xml#EditPortalPageColumnWidth -->\n"
            "<!-- Begin section widgetfile:/proc/thread-self/fd/791#main-decorator -->\n"
            "<span>CVE-2026-83542-RCE-OUTPUT&#x5b;uid&#x3d;1000&#x28;ubuntu&#x29;...</span>")

# ---- 负样本 ----
neg1 = ("POST /sfa/control/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n"
        '{"mainDecoratorLocation":"component://common/widget/CommonScreens.xml"}')
neg2 = ("POST /catalog/control/editPortalPageColumnWidth HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n"
        '{"mainDecoratorLocation":"component://x","note":"see http://example.com/help"}')
neg3 = ("GET /myportal/control/showPortalPage?mainDecoratorLocation=component://common/widget/CommonScreens.xml HTTP/1.1\r\nHost: x\r\n\r\n")
neg4 = ("POST /content/control/upload HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=--y\r\n\r\n"
        "----y\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhello world plain text")
neg5 = ("HTTP/1.1 200 \r\n\r\n<html><!-- Begin section widgetcomponent://marketing/widget/sfa/CommonScreens.xml#main-decorator -->ok</html>")

tests = [
    ("P1 载体包(真实攻击)", R210, carrier, "fwd", ["DROP"]),
    ("P2 暂存包(${groovy:})", R211, staging, "fwd", ["LOG"]),
    ("P3 暂存包(&#36;实体)", R211, staging_ent, "fwd", ["LOG"]),
    ("P4 响应包(成功指示)", R212, response, "bwd", ["LOG"]),
    ("N1 合法JSON(component://)", R210, neg1, "fwd", []),
    ("N2 JSON含他键http:链接", R210, neg2, "fwd", []),
    ("N3 门户GET带参数", R210, neg3, "fwd", []),
    ("N4 普通文件上传", R211, neg4, "fwd", []),
    ("N5 正常响应(component://)", R212, neg5, "bwd", []),
]

ok = True
for name, rules, data, dirn, expect in tests:
    got = simulate(rules, data, dirn)
    passed = got == expect
    ok &= passed
    print(f"[{'PASS' if passed else 'FAIL'}] {name}: got={got} expect={expect}")
print("ALL PASS" if ok else "SOME FAILED")
