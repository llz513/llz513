import subprocess, shutil, json, time

exe = shutil.which("lark-cli.cmd") or shutil.which("lark-cli")
token = "ZTEpsiz8AhPV41tdOglczmPOn8c"
queries = {
    "32s1wX": ["CVE-2026-76466", "CVE-2025-42884", "CVE-2026-123890", "CVE-2026-129448", "CVE-2026-121810"],
    "kIqDC3": ["76466", "42884", "123890", "129448", "121810"],
    "3qMXRb": ["76466", "42884", "123890", "129448", "121810"],
}
result = {}
for sheet_id, qs in queries.items():
    for q in qs:
        r = subprocess.run(
            [exe, "sheets", "+cells-search",
             "--spreadsheet-token", token,
             "--sheet-id", sheet_id,
             "--find", q,
             "--format", "json"],
            capture_output=True, text=True, encoding="utf-8")
        try:
            d = json.loads(r.stdout)
            matches = (d.get("data") or {}).get("matches") or []
            addrs = [m.get("address") for m in matches]
        except Exception:
            addrs = ["ERR:" + r.stdout[:150] + r.stderr[:100]]
        result.setdefault(sheet_id, {})[q] = addrs
        print(sheet_id, q, addrs[:5])
        time.sleep(0.3)

json.dump(result, open("state/coverage-search2.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=1)
