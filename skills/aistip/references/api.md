# HTTP API reference

Self-contained. Two product surfaces share host `api.tip.asiainfo-sec.com` but **different path prefixes and grants**.

| Surface | Base path | Skill file | Purpose |
|---------|-----------|------------|---------|
| **Sample SDK** (CLI twin) | `/ti_sdk/api/...` | this file | upload / download / report / icp |
| **Threat intel V1** | `/ti_platform/api/v1/...` | [api-ti-v1.md](api-ti-v1.md) | IP/domain/url/hash IOC, vuln, whitelist, family timeline, weekly intel |

If user asks IOC reputation, CVE lookup, whitelist, 银狐时间线, 威胁周报 → **api-ti-v1.md**, not sample report.

---

# A. Sample SDK (ti_sdk 3.0.0)

Verified live for sample paths (authoring `tests/results/api/` when present).

Base: `https://api.tip.asiainfo-sec.com:443`
## Auth / headers

```http
X-API-KEY: <key>
X-Client-Version: 3.0.0
```

Key resolution for HTTP headers (never invent a key):

1. `AISTIP_API_KEY` / `TIP_API_KEY` env  
2. Else **silent** read `key` from CLI `config.json` (beside resolved binary) — do not print  
3. Else ask user once  

If the user only needs **CLI** sample ops and is already initialized, **do not** demand env key.

Invalid key sample response:

```json
HTTP 401
{"allowed":false,"message":"API Key not found","reason":"invalid_api_key"}
```

## Client tips (verified)

| Topic | Rule |
|-------|------|
| JSON body | Prefer writing UTF-8 JSON to a file and `curl --data-binary @file` |
| PowerShell | Do not pass complex JSON via unquoted `-d` strings (shell mangles braces/quotes) |
| `fields` (HTTP) | **JSON array of strings**: `["sha256","size"]` — not `"sha256,size"` |
| `fields` (CLI) | Still comma-separated: `-fld sha256,size` |
| `resume` (HTTP) | **String** `"true"` / `"false"` — JSON boolean `false` returns 400 |
| Download success | `Content-Type: application/zip`, body magic `PK…`; header `Download-Count` may appear |
| Report success | JSON `{"report":[...]}` |
| ICP success | JSON `{"icp":[...]}` |

---

## 1. Sample upload

```http
POST /ti_sdk/api/sample/upload
Content-Type: multipart/form-data
```

| Part | Type | Notes |
|------|------|--------|
| file | binary | zip; ≤1000 files; ≤1GB |
| fileInfo | JSON string | `{"password":"...","fileSource":"..."}` |

```bash
curl -X POST \
  -H "X-API-KEY: $AISTIP_API_KEY" \
  -H "X-Client-Version: 3.0.0" \
  -F "file=@samples.zip;type=application/zip" \
  -F 'fileInfo={"password":"infected","fileSource":"sdk"}' \
  "https://api.tip.asiainfo-sec.com:443/ti_sdk/api/sample/upload"
```

Success `200` example:

```json
{"count":1,"filename":"upload_smoke.zip","hashes":["…sha256…"]}
```

---

## 2. Sample download

```http
POST /ti_sdk/api/sample/download
Content-Type: application/json
```

Body (hashes **or** query):

```json
{
  "hashes": ["sha256_or_sha1_or_md5"],
  "query": "size=100-200",
  "count": 1,
  "password": "infected",
  "resume": "false",
  "type": "pe"
}
```

```bash
cat > body.json <<'EOF'
{"query":"size=100-200","count":1,"password":"infected","resume":"false","type":"pe"}
EOF
curl -X POST \
  -H "Content-Type: application/json" \
  -H "X-API-KEY: $AISTIP_API_KEY" \
  -H "X-Client-Version: 3.0.0" \
  --data-binary @body.json \
  "https://api.tip.asiainfo-sec.com:443/ti_sdk/api/sample/download" \
  -o out.zip
```

Success `200`: zip binary (not JSON). Default archive password often `infected`.

---

## 3. Report download

```http
POST /ti_sdk/api/sample/report
Content-Type: application/json
```

```json
{
  "query": "size=100-200",
  "hashes": ["…"],
  "count": 2,
  "resume": "false",
  "type": "pe",
  "outMiss": false,
  "fields": ["sha256", "size", "filetype"],
  "aggs": false
}
```

**Important:** `fields` is a **string array** on HTTP. Omitting `fields` returns full report objects.

Success `200`:

```json
{"report":[{ "...": "..." }]}
```

---

## 4. ICP info

```http
POST /ti_sdk/api/icp/info
Content-Type: application/json
```

```json
{"query":"domain=baidu.com"}
```

Success `200`:

```json
{"icp":[{"domain":"…","…":"…"}]}
```

---

## Status codes

See `response-codes.md`. Live extras:

| HTTP | When |
|------|------|
| 200 | Success (JSON or zip) |
| 400 | Bad JSON shape (wrong `fields`/`resume` types, malformed body) |
| 401 | Invalid key / not found |

---

## CLI vs HTTP differences (quick)

| Item | CLI | HTTP JSON |
|------|-----|-----------|
| fields | `-fld a,b,c` string | `["a","b","c"]` array |
| resume | `-r` / `-r=false` | `"true"` / `"false"` strings |
| download result | file via `-o` | response body zip |
| auth | `init` config or `-k` | `X-API-KEY` header |

---

# B. Threat intel platform (ti_platform V1)

Full endpoint tables, severity enums, curl templates: **[api-ti-v1.md](api-ti-v1.md)**.

Quick map:

| Need | Method | Path |
|------|--------|------|
| IP / domain / URL IOC | GET | `/ti_platform/api/v1/{ip,domain,url}/query` |
| Hash intel JSON | GET | `/ti_platform/api/v1/hash/query` |
| Vuln by id | GET | `/ti_platform/api/v1/vuln/query` |
| Vuln by product | GET | `/ti_platform/api/v1/vuln/filtered/search` |
| Whitelist | GET | `/ti_platform/api/v1/whitelist/query` |
| Web mentions | GET | `/ti_platform/api/v1/search` |
| Security articles | POST | `/ti_platform/api/v1/security/search` body `{"ioc":"..."}` |
| Family timeline | GET | `/ti_platform/api/v1/threat/timeline/query` |
| Weekly list / one | GET | `/ti_platform/api/v1/ti/intelligence/weekly_reports` · `weekly_report` |
| Health | GET | `/ti_platform/api/v1/health` |

Auth: `X-API-KEY` only (no `X-Client-Version` required in V1 docs).  
Success body `code` **1000** or **0**.  
HTTP 403 `api_access_denied` → key lacks **ti_platform** module (sample `ti_sdk` may still work).