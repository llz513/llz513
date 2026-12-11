import subprocess, shutil, json, sys

exe = shutil.which("lark-cli.cmd") or shutil.which("lark-cli")
path = sys.argv[1]
r = subprocess.run(
    [exe, "im", "+messages-send",
     "--as", "bot",
     "--user-id", "ou_8a43285a73773ef12f8d936febe6f569",
     "--text", "@" + path,
     "--format", "json"],
    capture_output=True, text=True, encoding="utf-8")
open("state/push-result.json", "w", encoding="utf-8").write(r.stdout + ("\nERR:" + r.stderr if r.stderr else ""))
print(r.stdout[:600])
