import json, re, sys

raw = open("state/l1-messages-raw.json", encoding="utf-8").read()
try:
    data = json.loads(raw)
except Exception as e:
    print("PARSE FAIL", e); sys.exit(1)

def extract_texts(obj, acc):
    if isinstance(obj, dict):
        if obj.get("tag") == "text" and "text" in obj:
            acc.append(obj["text"])
        for v in obj.values():
            extract_texts(v, acc)
    elif isinstance(obj, list):
        for v in obj:
            extract_texts(v, acc)
    return acc

items = data.get("data", {}).get("items", [])
rows = []
for m in items:
    ts = int(m.get("create_time", 0)) // 1000
    mtype = m.get("msg_type")
    body = m.get("body", {}).get("content", "")
    texts = []
    try:
        content = json.loads(body)
        texts = extract_texts(content, [])
    except Exception:
        if body:
            texts = [body]
    joined = "\n".join(texts)
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", joined)))
    # disclosure date inside card text
    ddate = re.findall(r"(?:披露日期|发布时间|发现时间)[：:\s]*([0-9\-/年月日. ]{6,12})", joined)
    rows.append({
        "msg_id": m.get("message_id"),
        "time": ts,
        "type": mtype,
        "sender": m.get("sender", {}).get("id"),
        "cves": cves,
        "disclose": ddate[:3],
        "text": joined[:2000],
    })

import datetime
for r in rows:
    r["time_str"] = datetime.datetime.fromtimestamp(r["time"]).strftime("%Y-%m-%d %H:%M")

json.dump(rows, open("state/l1-parsed.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
for r in rows:
    try:
        line = r["time_str"] + " " + r["type"] + " | " + ",".join(r["cves"][:6]) + " | discl: " + str(r["disclose"]) + " | " + r["text"][:80].replace("\n", " ")
        sys.stdout.buffer.write((line + "\n").encode("utf-8", "replace"))
    except Exception as e:
        print("print err", e)
