# Hash lookup workflow (report first — sample download is optional)

When the user pastes a hash (“有没有这个样本 / 检测名是什么”), use this playbook.

Live lessons (2026-08): download can succeed while report is empty; `-h` cannot combine with `-c`; multi-engine names live in `last_analysis.results[]`.

---

## 0. Safety: do **not** download samples by default (mandatory)

| Rule | Detail |
|------|--------|
| Default | **Report / HC / intel only** — never run `download` / ti_sdk sample download unless the user clearly wants the file |
| User only asks “查一下 / 有没有 / 检测名” | `report -h` (and optional typed `-hc` / `sha*=`). **Stop.** Summarize. |
| Offer once (optional) | At most **one** calm question: “需要我帮你下载样本包吗？（默认不下载）” — if no / ignore, **do not download** |
| Explicit request | Only then: `download -h …` to `tmp/…` with password note |
| Why | Sample zips are **malware**; local AV may lock/quarantine; unnecessary risk and disk IO |
| Never | Auto-download “to be helpful”; extract and execute; leave samples on Desktop |

**Having a report** answers “库里有分析 / 检测名吗”.  
**Download** only answers “把二进制 zip 拉到本机” — different, riskier ask.

---

## 1. Classify the hash

| Length (hex) | Treat as | Query field | `-h` |
|--------------|----------|-------------|------|
| 32 | MD5 | `md5=` | yes |
| 40 | SHA1 | `sha1=` | yes |
| 64 | SHA256 | `sha256=` | yes |

Normalize to lowercase. Reject non-hex / wrong length before calling CLI.

---

## 2. Recommended CLI sequence

Use the **resolved** CLI path. Reports under `tmp/hash_<prefix>/reports` only unless user asked for sample.

```text
# A) DEFAULT — report by hash (detections / metadata) — NO -c
<cli> report -h <hash> -r=false -o tmp/hash_xxx/reports

# B) Optional typed HC (no file pull)
<cli> report -t pe -hc=true -r=false -q "sha1=<hash>"
# or sha256= / md5=

# C) ONLY if user explicitly wants the binary (or answered yes to one ask)
<cli> download -h <hash> -r=false -o tmp/hash_xxx/downloads -p infected
```

| Flag rule | Detail |
|-----------|--------|
| `-h` + `-c` | **Forbidden** (report & download) — CLI error |
| `-h` + `-hc` | N/A for hash list mode; `-hc` is for `-q` |
| `-t` with `-h` | Optional; default often pe. If report empty, retry without `-t` or other types only if needed |
| Zip password | usually `infected` (only when user requested download) |

### HTTP twin (ti_sdk)

```json
POST /ti_sdk/api/sample/report
{"hashes":["<hash>"],"resume":"false"}
```

```json
POST /ti_sdk/api/sample/download
{"hashes":["<hash>"],"resume":"false","password":"infected"}
```

- Report missing → HTTP **404** `{"error":"no sample report found"}` (same meaning as CLI).
- **ti_platform** `GET /api/v1/hash/query?hash=` is a **different** intel API (module grant); not a substitute for sample zip. See [api-ti-v1.md](api-ti-v1.md).

---

## 3. Interpret outcomes (critical)

### Default path (report only — no download)

| report `-h` | Tell the user |
|-------------|---------------|
| success (json) | **有报告** — hashes, severity, detection table; 梦蝶 md_ 有/无 |
| `no sample report found` / 0 / HTTP 404 | **无分析报告** — 不能列多引擎名；可一句询问是否要尝试下载样本（默认不下载） |
| auth/type error | Fix env/grant; do not download as workaround |

Do **not** run download just to “confirm the sample exists” unless the user cares about the binary.

### If user requested download

| download `-h` | report `-h` | Tell the user |
|---------------|-------------|----------------|
| success (zip) | success (json) | 有样本包 + 有报告；list detections；path under `tmp/` |
| success | empty | **有样本、无报告** — 无检测名 |
| empty | empty | 库中无样本/无报告（或无权限） |
| success | success, no `md_*` | 第三方引擎分析有；非梦蝶-md 语料 |

**Never** claim “有检测名” from download alone.  
**Never** claim full “库里没有” from report-empty alone **if** user only asked for intel — say “无报告”; only after explicit download failure say “无样本文件”.

Webshell-class gap (report hits, sample cold): see [query/query-webshell.md](query/query-webshell.md) — still don’t download unless asked.

---

## 4. Parse report JSON for detection names

### Shape (live)

Top-level often:

```json
{"report":[ { "hash": {...}, "fileinfo": {...}, "last_analysis": {...}, ... } ]}
```

| Want | Path |
|------|------|
| SHA256/SHA1/MD5 | `hash.sha256` / `hash.sha1` / `hash.md5` (also check `fileinfo`) |
| Size / names | `fileinfo.size`, `meaningful_name`, `names[]` |
| Packer | `packers` |
| Severity rollup | `threat_severity`, `pop_threat_class` |
| Engine stats | `last_analysis.stats` (`malicious` / `undetected` / …) |
| **Per-engine names** | `last_analysis.results` → **array** of objects |
| 梦蝶 | `md_info` / `analysis.md_*` — often **absent** |
| Sandbox | `sandbox_verdicts[]` |

### `last_analysis.results[]` object fields

| Field | Example |
|-------|---------|
| `engine_name` | `Microsoft` |
| `category` | `malicious` / `undetected` / `timeout` / `failure` / `type-unsupported` |
| `result` | `Trojan:Win32/Wacatac.B!ml` or null |
| `method` | e.g. blacklist |
| `engine_version` / `engine_update` | metadata |

**List detections for analysts:** keep rows where `category == "malicious"` (optionally also non-empty `result` excluding undetected/timeout/failure/type-unsupported).

### PowerShell pitfall

`ConvertFrom-Json` may not expose `results` as a clean engine map. Prefer:

1. `System.Web.Script.Serialization.JavaScriptSerializer`, or  
2. Walk array: each element has `engine_name` + `category` + `result`.

Do **not** treat `results` as `SyncRoot` / .NET collection noise.

### Search field vs report field

| Query (`-q`) | Report JSON |
|--------------|-------------|
| `analysis.result_infos` | `last_analysis.results[]` |
| `exists=analysis.md_result` | presence of `md_info` / md fields |

---

## 5. Analyst reply template

```text
- 报告: 有/无
- 哈希: sha256 / sha1 / md5（来自报告）
- 大小 / 名 / 壳
- 威胁摘要: threat_severity / pop_threat_class
- 检出: N malicious — table engine | result
- 梦蝶 md_: 有/无
- 沙箱: 一句话
- 报告路径: tmp/hash_xxx/reports/...
- 样本: 未下载（默认） / 或用户要求后的 zip 路径
```

If report missing: state 无报告; **optional one line** — 如需样本文件可说明，默认不下载.

Rate limit: space calls ≥700ms. If user did download: warn zip is malware; password often `infected`; local AV may lock extract.

---

## 6. Quick examples

```powershell
$cli = # resolved path
$h = '23f5c4e882ccf9de6abe8e55b3363108d5991159'  # sha1
New-Item -Force -ItemType Directory tmp/hash23f5/reports | Out-Null
& $cli report -h $h -r=false -o tmp/hash23f5/reports
# download ONLY if user asked:
# & $cli download -h $h -r=false -o tmp/hash23f5/downloads
```

```text
# typed HC
sha1=23f5c4e882ccf9de6abe8e55b3363108d5991159
sha256=80ade730e85b8bddf54bdbf0bd276bdf742830d11af453a904bc83525f5c4cad
```
