import subprocess, shutil, json, sys

exe = shutil.which("lark-cli.cmd") or shutil.which("lark-cli")
token = "ZTEpsiz8AhPV41tdOglczmPOn8c"
cves = sys.argv[1:]
result = {}
for sheet_id in ["32s1wX", "kIqDC3", "3qMXRb"]:
    for cve in cves:
        r = subprocess.run(
            [exe, "sheets", "+cells-search",
             "--spreadsheet-token", token,
             "--sheet-id", sheet_id,
             "--find", cve,
             "--format", "json"],
            capture_output=True, text=True, encoding="utf-8")
        try:
            d = json.loads(r.stdout)
        except Exception:
            result.setdefault(cve, {})[sheet_id] = {"error": r.stdout[:200] + r.stderr[:200]}
            continue
        matches = (d.get("data") or {}).get("matches") or []
        addrs = [m.get("address") for m in matches]
        result.setdefault(cve, {})[sheet_id] = addrs

json.dump(result, open("state/coverage-search.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=1)
for cve, sheets in result.items():
    print(cve, json.dumps(sheets, ensure_ascii=False))
