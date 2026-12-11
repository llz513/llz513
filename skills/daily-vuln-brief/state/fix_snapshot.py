import json

snap = json.load(open("state/last-brief.json", encoding="utf-8-sig"))
snap["pushed_message_id"] = "om_x100b7f093edba4b4b095fce17682d54"
snap["pushed_message_note"] = "14:02 修正版（14:00 旧版 om_x100b7f092936c8acb32debde01fef6b 内容已被并发执行修正，以此版为准）"
snap["report"] = "E:\\AI-应急响应\\skills\\daily-vuln-brief\\daily-brief\\2026-11-23.md"
json.dump(snap, open("state/last-brief.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=1)
print("ok", snap["date"], len(snap["seen_ids"]), snap["pushed_message_id"])
