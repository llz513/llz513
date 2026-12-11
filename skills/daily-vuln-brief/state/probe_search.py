import subprocess, shutil, json

exe = shutil.which("lark-cli.cmd") or shutil.which("lark-cli")
token = "ZTEpsiz8AhPV41tdOglczmPOn8c"
r = subprocess.run(
    [exe, "sheets", "+cells-search",
     "--spreadsheet-token", token,
     "--sheet-id", "kIqDC3",
     "--find", "115560",
     "--format", "json"],
    capture_output=True, text=True, encoding="utf-8")
print("rc", r.returncode)
print(r.stdout[:800])
print(r.stderr[:300])
