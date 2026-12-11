import subprocess, shutil, json

exe = shutil.which("lark-cli.cmd") or shutil.which("lark-cli")
mid = "om_x100b7f093edba4b4b095fce17682d54"
r = subprocess.run(
    [exe, "api", "GET", f"/open-apis/im/v1/messages/{mid}", "--format", "json"],
    capture_output=True, text=True, encoding="utf-8")
open("state/push-verify.json", "w", encoding="utf-8").write(r.stdout)
d = json.loads(r.stdout)
items = d.get("data", {}).get("items", [])
for m in items:
    body = m.get("body", {}).get("content", "")
    print("msg_type:", m.get("msg_type"), "content_len:", len(body))
    print(body[:300])
