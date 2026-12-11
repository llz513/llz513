import json

# load snapshot
snap = json.load(open("state/last-brief.json", encoding="utf-8"))
seen = snap.get("seen_ids", {})

new_ids = {
    "CVE-2026-76466": 1,
    "CVE-2025-42884": 1,
    "CVE-2026-123890": 1,
    "CVE-2026-129448": 1,
    "CVE-2026-121810": 1,
    "CVE-2026-109618": 1,
    "CVE-2026-109619": 1,
    "CVE-2025-58034": 1,
    "CVE-2025-12916": 1,
    "CVE-2025-31133": 1,
    "CVE-2025-52565": 1,
}
for k, v in new_ids.items():
    seen[k] = seen.get(k, 0) + v

out = {
    "date": "2026-11-23",
    "seen_ids": seen,
    "pushed": True,
    "updated": "2026-11-23T14:01:00+08:00",
    "kev_catalog": "2026.11.20",
    "kev_fetched": "2026-11-20",
    "report": "E:\\AI-应急响应\\skills\\daily-vuln-brief\\daily-brief\\2026-11-23.md",
    "pushed_message_id": "om_x100b7f092936c8acb32debde01fef6b",
}
json.dump(out, open("state/last-brief.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=1)
print("snapshot updated, seen_ids:", len(seen))
