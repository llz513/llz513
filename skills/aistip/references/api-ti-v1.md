# Threat Intelligence Platform API (ti_platform V1)

IOC / vuln / whitelist / family timeline / weekly intel HTTP API.  
**Separate from** sample SDK (`/ti_sdk/...` in [api.md](api.md)).

Source distilled from upstream *亚信威胁情报V1 API* (authoring `docs/api/threat-intel-v1-api.md`).

---

## Base

```text
https://api.tip.asiainfo-sec.com/ti_platform
```

(Optional explicit port `:443`.)

## Auth

```http
X-API-KEY: <key>
```

Header key resolution: env `AISTIP_API_KEY` / `TIP_API_KEY` → else silent `config.json` beside CLI → else **ask user once**.  
Do not ask if env or local init config already provides a key.

Header name is case-insensitive in examples (`X-API-KEY` / `x-api-key`).

### Gateway vs API body codes

| Layer | Example | Meaning |
|-------|---------|---------|
| HTTP 403 + `reason: api_access_denied` | `{"allowed":false,"message":"no authorization found",...}` | Key has **no ti_platform grant** (module permission). Not a wrong path. |
| HTTP 200 + body `code` | see below | Application result |

### Application `code` (body)

| code | Meaning |
|------|---------|
| **1000** | OK (most intel endpoints) |
| **0** | OK on some endpoints (docs: health; also listed on timeline/weekly) — treat **0 or 1000** as success |
| 1001 | Missing API key |
| 1002 | Bad parameters |
| 1003 | Internal error |

### Shared IOC severity / confidence (ip/domain/url)

| Field | Values |
|-------|--------|
| `severity` | `-1` whitelist, `0` unknown, `1` low, `2` medium, `3` high |
| `confidence` | `1` low, `2` medium, `3` high |
| `status` | `1` active/valid, `0` expired |
| `ioc_type` | `ip` / `domain` / `url` |

---

## Endpoint index

| # | Use when | Method | Path |
|---|----------|--------|------|
| 1.1 | IP reputation / families / geo | GET | `/api/v1/ip/query` |
| 1.2 | Domain reputation | GET | `/api/v1/domain/query` |
| 1.3 | URL reputation | GET | `/api/v1/url/query` |
| 1.4 | File hash multi-engine report | GET | `/api/v1/hash/query` |
| 1.5 | Vuln by CVE/CNVD/CNNVD/AVE id | GET | `/api/v1/vuln/query` |
| 1.6 | Open-web mentions of IOC | GET | `/api/v1/search` |
| 1.7 | Whitelist check | GET | `/api/v1/whitelist/query` |
| 1.8 | Security-event articles for IOC | **POST** | `/api/v1/security/search` |
| 1.9 | Vulns by product (+ version) | GET | `/api/v1/vuln/filtered/search` |
| 1.10 | Platform health | GET | `/api/v1/health` |
| 1.11 | Malware family timeline | GET | `/api/v1/threat/timeline/query` |
| 1.12 | Weekly intel list | GET | `/api/v1/ti/intelligence/weekly_reports` |
| 1.13 | One weekly report by title | GET | `/api/v1/ti/intelligence/weekly_report` |

**Not** the CLI `report`/`download` sample APIs — those stay under `/ti_sdk/`.

---

## Client rules

| Topic | Rule |
|-------|------|
| Method | GET + query string except **1.8 POST JSON** |
| Encoding | URL-encode query values (esp. URL IOC, weekly `title` with `·` / spaces) |
| JSON body | Write UTF-8 file + `curl --data-binary @file` on Windows |
| Rate limit | Same product **100/min**; space ≥700ms |
| Output | Save under `tmp/ti_v1/`; never log full API key |
| Single value | Docs: one IP/domain/url/hash/id per call |

```bash
# template
export AISTIP_API_KEY='…'   # or ask user
BASE='https://api.tip.asiainfo-sec.com/ti_platform'
curl -sS -H "X-API-KEY: $AISTIP_API_KEY" \
  "$BASE/api/v1/ip/query?ip=47.86.169.240" -o tmp/ti_v1/ip.json
```

```powershell
$base = 'https://api.tip.asiainfo-sec.com/ti_platform'
$key = $env:AISTIP_API_KEY
curl.exe -sS -H "X-API-KEY: $key" `
  "$base/api/v1/ip/query?ip=47.86.169.240" -o tmp/ti_v1/ip.json
```

---

## 1.1 IP query

`GET /api/v1/ip/query?ip=<ip>`

| Param | Req | Notes |
|-------|----------|-------|
| `ip` | yes | Single IPv4/IPv6 string |

**data (high level):** `ioc`, `ioc_type`, `severity`, `confidence`, `status`, `first_seen`, `update_date`, `active_families[]`, `active_categories[]`, `asia_records[]` (port/category/family hits), `c_segment_ips[]`, `ip_geo` (asn/city/country/isp/province/scene).

```bash
curl -sS -H "X-API-KEY: $AISTIP_API_KEY" \
  "$BASE/api/v1/ip/query?ip=47.86.169.240"
```

---

## 1.2 Domain query

`GET /api/v1/domain/query?domain=<domain>`

| Param | Req |
|-------|----------|
| `domain` | yes |

**data:** same IOC core fields as IP where applicable; domain-specific association objects per live payload (see docs examples).

```bash
curl -sS -H "X-API-KEY: $AISTIP_API_KEY" \
  "$BASE/api/v1/domain/query?domain=update.wechat-work-corp.com"
```

---

## 1.3 URL query

`GET /api/v1/url/query?url=<url>`

| Param | Req | Notes |
|-------|----------|-------|
| `url` | yes | Full URL; **must URL-encode** |

```bash
curl -sS -G -H "X-API-KEY: $AISTIP_API_KEY" \
  --data-urlencode 'url=http://107.172.93.32/winx/vbc.exe' \
  "$BASE/api/v1/url/query"
```

---

## 1.4 Hash query

`GET /api/v1/hash/query?hash=<md5|sha1|sha256>`

| Param | Req |
|-------|----------|
| `hash` | yes | One of md5 / sha1 / sha256 |

**data:** large multi-engine file intelligence object (hashes, detections, tags, sandbox/yara-style sections, etc.). Prefer saving full JSON to file; summarize `severity`/engines/family for the user.

```bash
curl -sS -H "X-API-KEY: $AISTIP_API_KEY" \
  "$BASE/api/v1/hash/query?hash=000000f094ee6217c617ed3e297e11ec0c55030b64cd0703bb280ce2266a33e9" \
  -o tmp/ti_v1/hash.json
```

**vs CLI:** hash **sample package** pull stays `download`/`ti_sdk`; this endpoint is **intelligence JSON**, not zip download.

---

## 1.5 Vulnerability detail

`GET /api/v1/vuln/query?id=<id>`

| Param | Req | Notes |
|-------|----------|-------|
| `id` | yes | CVE / CNVD / CNNVD / AVE (AsiaInfo id), single |

**data (selected):** `id` (AVE-…), `cve_id`, `cnvd_id`, `cnnvd_id`, `name`, `description`, `category`, `cwes`, `risk`, `score`, CVSS objects, `cpe_info`, `platform`, `vendor`, `product`, `affected_versions`, `poc_exists`/`pocs`, `in_the_wild`, `patch_exists`/`patch_info`, `reference_link`, `apt_groups`, `is_exploitable`, `attack_vector`, `is_has_exp`, `fixed_version`, `github_id`, …

```bash
curl -sS -H "X-API-KEY: $AISTIP_API_KEY" \
  "$BASE/api/v1/vuln/query?id=CVE-2021-44228"
```

---

## 1.6 Web search (open mentions)

`GET /api/v1/search?query=<ip|domain|url>`

| Param | Req |
|-------|----------|
| `query` | yes | Single ip / domain / url string |

**data.results[]:** `title`, `url`, `description`, `position`.

```bash
curl -sS -H "X-API-KEY: $AISTIP_API_KEY" \
  "$BASE/api/v1/search?query=38.91.115.138"
```

---

## 1.7 Whitelist

`GET /api/v1/whitelist/query?type=<ip|domain>&value=<value>`

| Param | Req | Notes |
|-------|----------|-------|
| `type` | yes | enum: `ip` or `domain` |
| `value` | yes | IP or domain string |

**data:** `is_white` (bool), `meta` (`type`, `query_value`, `cascade`).

```bash
curl -sS -H "X-API-KEY: $AISTIP_API_KEY" \
  "$BASE/api/v1/whitelist/query?type=domain&value=google.com"
```

---

## 1.8 Security event search

`POST /api/v1/security/search`  
`Content-Type: application/json`

| Body field | Req | Notes |
|------------|----------|-------|
| `ioc` | yes | ip / domain / url string |

**data[]:** `title`, `summary`, `article_url`, `published_date`, `highlight`.

```bash
cat > tmp/ti_v1/sec.json <<'EOF'
{"ioc":"115.68.95.128"}
EOF
curl -sS -X POST \
  -H "Content-Type: application/json" \
  -H "X-API-KEY: $AISTIP_API_KEY" \
  --data-binary @tmp/ti_v1/sec.json \
  "$BASE/api/v1/security/search"
```

---

## 1.9 Vuln filtered by product

`GET /api/v1/vuln/filtered/search`

| Param | Req | Notes |
|-------|----------|-------|
| `product` | yes | Product name (e.g. `firefox`) |
| `affected_version` | no | Version string |
| `page` | no | default 1 |
| `num` | no | default 10, max 50 |

**data:** paginated vuln objects (same shape family as 1.5).

```bash
curl -sS -H "X-API-KEY: $AISTIP_API_KEY" \
  "$BASE/api/v1/vuln/filtered/search?product=firefox&affected_version=17.0.6&page=1&num=2"
```

---

## 1.10 Health

`GET /api/v1/health` — no query params.

```json
{"code":0,"data":{"status":"available"},"message":"ok"}
```

Useful first call after grant to verify access.

---

## 1.11 Threat family timeline

`GET /api/v1/threat/timeline/query?family_name=<name>`

| Param | Req | Notes |
|-------|----------|-------|
| `family_name` | yes | e.g. `silverfox` |

**data:** `apt_name`, `apt_name_alias[]`, `active_since`, `last_seen`, `timeline_data[]` (date/title/summary/source_url/ioc_count/threat_families), optional long `timeline_paper` markdown.

```bash
curl -sS -H "X-API-KEY: $AISTIP_API_KEY" \
  "$BASE/api/v1/threat/timeline/query?family_name=silverfox" \
  -o tmp/ti_v1/timeline.json
```

---

## 1.12 Weekly reports list

`GET /api/v1/ti/intelligence/weekly_reports`

| Param | Req | Notes |
|-------|----------|-------|
| `page` | no | default 1 |
| `num` | no | default 20, max 50 |

**data:** `list[]` with `title`, `description`, `coverage_start`, `coverage_end`, `create_time`; plus `page`, `num`, `total`.

```bash
curl -sS -H "X-API-KEY: $AISTIP_API_KEY" \
  "$BASE/api/v1/ti/intelligence/weekly_reports?page=1&num=10"
```

---

## 1.13 Single weekly report

`GET /api/v1/ti/intelligence/weekly_report?title=<exact title>`

| Param | Req | Notes |
|-------|----------|-------|
| `title` | yes | Exact title from list, e.g. `威胁情报周报_·_第_030_期` — **URL-encode** |

**data:** `title`, `description`, `content` (full markdown), `create_time`.

```bash
curl -sS -G -H "X-API-KEY: $AISTIP_API_KEY" \
  --data-urlencode 'title=威胁情报周报_·_第_030_期' \
  "$BASE/api/v1/ti/intelligence/weekly_report"
```

---

## Analyst routing (when to use which)

| User need | Call |
|-----------|------|
| “这个 IP/域名/URL 恶不恶意” | 1.1 / 1.2 / 1.3 |
| “这个 hash 多引擎结果” | 1.4 (intel JSON) **or** CLI `report` for sample-library fields |
| “CVE-xxxx 详情 / 是否在野” | 1.5 |
| “某产品某版本有哪些洞” | 1.9 |
| “是不是白名单” | 1.7 |
| “公开网页有没有提到这个 IOC” | 1.6 |
| “安全事件/通告关联” | 1.8 POST |
| “银狐/某家族时间线” | 1.11 |
| “本周威胁周报” | 1.12 then 1.13 |
| “下载样本 zip” | **not here** → CLI/`ti_sdk` download |

---

## Live verification note

| When | Result |
|------|--------|
| Key **without** ti_platform grant | HTTP 403 `reason=api_access_denied` (`allowed=false`) while `/ti_sdk/` may still 200 |
| Key **with** grant (authoring 2026-08-05) | All 13 routes HTTP 200; body `code` **0** (health) or **1000** (others) |

On 403 `api_access_denied`: ask user/admin to enable 威胁情报 V1 / ti_platform on the key — do not invent alternate bases.  
Sanitized matrix: authoring `tests/results/api/TI_PLATFORM_V1_PROBE.md`.