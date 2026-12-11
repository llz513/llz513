---
name: aistip
description: >
  Operate AsiaInfo TIP SDK/CLI (aistip) and HTTP APIs: verified sample queries,
  report/download/upload/ICP, plus ti_platform V1 threat-intel (IP/domain/URL/hash IOC,
  vuln CVE, whitelist, family timeline, weekly intel). Use for aistip, 亚信威胁情报,
  tip.asiainfo-sec.com, 梦蝶, IOC reputation, malware family/hash hunt, PE/ELF/Android
  sample pull, or ICP — even without saying "CLI". Not generic VT website essays.
license: Proprietary. Internal AsiaInfo use unless otherwise licensed.
compatibility: >
  Requires network to api.tip.asiainfo-sec.com. CLI paths need local aistip 3.x binary.
  ti_platform V1 is HTTP-only (module grant on API key). Respect 100 req/min.
metadata:
  version: "1.4.0"
  product: "AsiaInfo TIP"
  cli_version: "3.0.5"
  status: "v1.4.0"
  author: "zhuangph@asiainfo-sec.com"
---

# aistip skill v1.4.0

**Product package** for production agents helping analysts.  
Only: `SKILL.md` + `references/` + `scripts/`.

## Binary: resolve first — never assume the name

The CLI may be named `aistip`, `aistip.exe`, `tipcli`, `aistip_windows_3_0_0.exe`, etc.

**Correct production flow:**

1. **Resolve** the real executable path (see below).  
2. **If not found** → calm onboarding: ask user to download the official build **or** provide a path / set `AISTIP_BIN` / place under `./bin/<platform>/`. **Stop. Do not invent a name or path.**  
3. **If found** → use **that path for every later command** (do not switch to a hardcoded `aistip`/`tipcli` string).

Resolve order:

1. `AISTIP_BIN` / `AISTIP_PATH` (must be an existing **file**)  
2. `PATH` (`aistip` / `aistip.exe` / whatever the install registered)  
3. `./bin/windows|linux|mac|arm/aistip(.exe)` under **cwd**  
4. `scripts/resolve_aistip.ps1` / `.py` (same rules; cwd-scoped)

**Forbidden:** Recurse HOME/Desktop/sibling repos; treat a **directory** named `aistip` as the CLI; hardcode a filename when a different path was already resolved.

## Config file location (hard rule — no global search)

After `init`, TIP writes config **next to the CLI executable only** (same folder as `tipcli` / `aistip.exe` / whatever was resolved):

```text
<dir>/tipcli.exe          ← resolved CLI
<dir>/config.json         ← ONLY place to look (key, url, …)
<dir>/clientID            ← optional sibling
```

| Do | Do **not** |
|----|------------|
| `Join-Path (Split-Path $cli) 'config.json'` | `Get-ChildItem $HOME -Recurse -Filter config.json` |
| Check that one path after resolve | Search Desktop / whole disk / “TIP” folders |
| If missing → not inited (env or ask) | Invent other config paths |

**Order:** resolve CLI file **first** → config = **that file’s directory** + `config.json`. Never search for config without a resolved binary.

In agent shell sessions it is fine to keep the resolved path in a shell variable **after** resolve succeeds — that variable means “the user’s real CLI”, not a guessed product name.

## When to load references

| Situation | Read |
|-----------|------|
| Env / shell / encoding / missing CLI | [references/runtime-environment.md](references/runtime-environment.md) |
| `-hc` / `-o` / `-c` / quoting / `&&` | [references/cli-flag-order.md](references/cli-flag-order.md) |
| **User pastes hash** (有没有样本 / 检测名) | [references/hash-lookup.md](references/hash-lookup.md) |
| Build a query | [references/query-syntax.md](references/query-syntax.md) → basic∪type **md** tables; deep ES map → `query/syntax-json/<one>.json` only |
| HTTP sample SDK (upload/download/report/icp) | [references/api.md](references/api.md) |
| HTTP threat intel V1 (IP/domain/url/hash/vuln/whitelist/timeline/weekly) | [references/api-ti-v1.md](references/api-ti-v1.md) |
| User product language (亚信扫描器 / **梦蝶** / 扫描引擎 / 家族 / 加壳 / 包名…) | [references/field-name-map.md](references/field-name-map.md) → `references/field-maps/map-<type>.md` |
| Engine/tag/family **exact enum tokens** | [references/field-enums.md](references/field-enums.md) → `references/enums/*` |
| Packers | [references/packer-keywords.md](references/packer-keywords.md) |

## Language

- Skill: English identifiers.  
- **Reply in the user’s language.** Analyst-facing.

## Preflight (all OS — calm)

Detect **binary** and **already-initialized** state first.  
Missing CLI is onboarding. **Already `init`’d customers must NOT be asked for API key again.**

### Shared steps

1. Soft-check: env path / PATH / `./bin/<platform>/` **file** exists.  
2. Missing binary → ask user (download **or** path). Stop.  
3. Found → remember full path for all invokes.  
4. **Init check — only** `Split-Path(CLI) + config.json` (same dir as tipcli). Non-empty `key` → **ready**, no key ask. **Never** global/recursive config hunt.  
5. That path missing → env `AISTIP_API_KEY`/`TIP_API_KEY` → else **ask once** → `init -k` (writes config beside CLI).  
6. UTF-8 + `tmp/reports|downloads|icp`.  
7. Smoke: `<resolved> help version` (no key needed).

| Platform dir | Typical file |
|--------------|--------------|
| `bin/windows/` | `aistip.exe` (name may differ if user placed another build) |
| `bin/linux/` / `bin/mac/` / `bin/arm/` | usually `aistip` |

**Init artifact:** `config.json` next to the CLI (fields include `key`, `url`, …). Contains secret — **never print, log, or commit** the key. `help init` may dump key → avoid capturing unredacted.

### Windows PowerShell

```powershell
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$cli = $null
if ($env:AISTIP_BIN -and (Test-Path -LiteralPath $env:AISTIP_BIN -PathType Leaf)) {
  $cli = (Resolve-Path -LiteralPath $env:AISTIP_BIN).Path
} elseif (Test-Path -LiteralPath ".\bin\windows\aistip.exe" -PathType Leaf) {
  $cli = (Resolve-Path -LiteralPath ".\bin\windows\aistip.exe").Path
}
if (-not $cli) {
  # Ask user: install official CLI OR set AISTIP_BIN OR place under .\bin\windows\
  # STOP
} else {
  New-Item -ItemType Directory -Force -Path tmp\reports,tmp\downloads,tmp\icp | Out-Null
  $cfg = Join-Path (Split-Path -Parent $cli) 'config.json'
  $inited = $false
  if (Test-Path -LiteralPath $cfg -PathType Leaf) {
    # ready if file has non-empty "key" — do NOT Write-Host the value
    $inited = $true  # treat present config as initialized; verify with smoke if unsure
  }
  & $cli help version
  # CLI report/download: if $inited, just run — no key prompt
  # HTTP only: prefer $env:AISTIP_API_KEY; else read key from config silently; else ask
}
```

### Windows cmd.exe

```bat
chcp 65001 >nul
if defined AISTIP_BIN if exist "%AISTIP_BIN%" (
  "%AISTIP_BIN%" help version
) else if exist "bin\windows\aistip.exe" (
  "bin\windows\aistip.exe" help version
) else (
  echo Please install CLI or set AISTIP_BIN or place bin\windows\aistip.exe
)
```

### Linux / macOS / ARM — bash or zsh

```bash
export LANG="${LANG:-en_US.UTF-8}"
# platform: linux | mac | arm
plat=linux
case "$(uname -s)" in Darwin) plat=mac;; Linux)
  case "$(uname -m)" in aarch64|arm64|arm*) plat=arm;; esac;;
esac

CLI="${AISTIP_BIN:-}"
if [ -z "$CLI" ] && [ -f "./bin/$plat/aistip" ]; then CLI="./bin/$plat/aistip"; fi
if [ -z "$CLI" ] && command -v aistip >/dev/null 2>&1; then CLI="$(command -v aistip)"; fi
if [ -z "$CLI" ] && command -v tipcli >/dev/null 2>&1; then CLI="$(command -v tipcli)"; fi

if [ -z "$CLI" ] || [ ! -f "$CLI" ]; then
  echo "Please install official CLI for $plat, or export AISTIP_BIN=/path/to/cli, or place ./bin/$plat/aistip"
  # STOP
else
  chmod +x "$CLI" 2>/dev/null || true
  mkdir -p tmp/reports tmp/downloads tmp/icp
  "$CLI" help version
  # later: "$CLI" report ...
fi
```

Full detail: [runtime-environment.md](references/runtime-environment.md).

## Default workflow

```text
- [ ] 1. Resolve CLI path (or ask user if missing)
- [ ] 2. Detect init (config.json beside CLI) — skip key ask if ready
- [ ] 3. Only if not inited: env key → ask user → init -k
- [ ] 4. Compact query  OR  hash playbook (hash-lookup.md)
- [ ] 5. -hc validate (queries only)
- [ ] 6. report/download; explain to user
```

### Hash paste (fast path)

1. Length → md5/sha1/sha256.  
2. **Only** `report -h <hash> -r=false -o tmp/.../reports` (**no** `-c`).  
3. Parse detections from `last_analysis.results[]` (`engine_name` + `category=malicious`).  
4. **Do not download** the sample unless the user explicitly asks (or says yes to **one** optional offer).  
5. Report empty → 无分析报告; do **not** auto-download to “confirm”; never invent detection names.

## Query quoting (product-preferred)

- One shell string for `-q`  
- **`&&` / `||` with no spaces**  
- **No inner quotes** on multi-word values  
- **Engine names:** look up exact tokens in [field-enums.md](references/field-enums.md) / `enums/pe-engine-names.md`  
  (e.g. 谷歌安全浏览 → `google_safebrowsing`, 火绒 → `huorong`, 腾讯 → `Tencent` — do not invent)

After resolve succeeds, invoke **the resolved executable**:

```powershell
# $cli = path from preflight (whatever the user actually has)
& $cli report -t pe -q "analysis.result_infos=malicious huorong&&analysis.result_infos=undetected Tencent" -hc -r=false
& $cli report -t pe -q "analysis.result_infos=malicious google_safebrowsing" -hc -r=false
```

```bash
"$CLI" report -t pe -q "analysis.result_infos=malicious huorong&&analysis.result_infos=undetected Tencent" -hc -r=false
```

If documenting for humans without a resolved path, show the pattern with a placeholder path they already confirmed, not a guessed brand name.

Details: [cli-flag-order.md](references/cli-flag-order.md).

## Gotchas

1. **Product language ≠ field name.** Always map via [field-name-map.md](references/field-name-map.md) + `field-maps/map-<type>.md` (help 描述→字段). Never assume the agent “knows” 亚信扫描器 from `md_result` alone.  
2. **梦蝶判黑（历史）→ `exists=analysis.md_result`** (not colon `exists:`); tighten `&&analysis.md_confidence=A`. Do **not** use only `md_result=malicious` for “all 梦蝶 black”. 亚信/梦蝶 fields = `analysis.md_*`; third-party AV = `result_infos` + enums.  
3. **Query fields = basic (common) ∪ type-specific.** Open `syntax-index/basic.md` + `syntax-index/<type>.md`.  
4. **Search kinds:** 模糊=`match_phrase`, 精确=`term`, 范围=`range` — fuzzy is first-class (`result_infos`, `md_result`, …).  
5. **`result_infos` bound pair:** `malicious BitDefender` = that engine malicious; not nested engine∧any-malicious.  
6. **Non-semantic tokens** (engines/tags/families): open `enums/*`, do not invent.  
7. **Use the resolved CLI path**; missing → ask user (no disk-wide search).  
8. **Config only beside resolved CLI** (`…/tipcli` → `…/config.json`). No disk-wide search. Already inited → never re-ask key.  
9. Compact `&&` (no spaces); no inner quotes on multi-word values.  
10. `-h` = **hashes** (not help); **`-h`/`-hc` never with `-c`**; rate limit **100/min**.  
11. **Default: no sample download.** Query/report/HC only; download only on explicit request.  
12. **Sample ≠ report** when user did request download.  
13. Detection names from report `last_analysis.results[]` — not zip.  
14. `-t android` + `andro.*`.  
15. UTF-8 on Windows; `-r=false` to restart resume.  
16. HTTP: `fields` = JSON array; `resume` = string; IOC → ti_platform.  
17. HTTP 403 `api_access_denied` on `/ti_platform/` → missing intel module grant.  
18. **Upload storage (3.0.5):** `-uth`/`-uploadToHot` = `true`/`false` or `1`/`0` (default `true`); `-bn`/`-bucketName` = `samples`/`tip-pcap`/`tip-report` (default `samples`). **`report -t all`** spans all types; prefer basic/common query fields, not type-only fields.


## Credentials (order matters)

| Priority | CLI sample ops | HTTP (ti_sdk / ti_platform) |
|----------|----------------|------------------------------|
| 1 | **Already init** (`config.json` beside CLI with key) → use CLI as-is | Env `AISTIP_API_KEY` / `TIP_API_KEY` |
| 2 | Env key → `init -k` only if not inited | Silent read key from CLI `config.json` (never print) |
| 3 | **Ask user once** → `init -k` | **Ask user once** for header |

**Forbidden:** Prompt for key when config already exists and CLI auth works.  
**Forbidden:** Echo/full-log `help init` or `config.json` key material.  
Never store key inside the skill tree. Details: [runtime-environment.md](references/runtime-environment.md) § credentials.

## Types

`-t`: pe elf webshell android apple archives common rombios script office  
`report -t all`: all sample types in one run (cross-type reports).  
ICP: subcommand `icp`.

## More examples (after resolve)

Replace `<cli>` with the resolved path:

```text
<cli> report -t pe -q "size=100-5000" -hc -r=false
<cli> report -t pe -q "malware.family=silverfox" -hc -r=false
<cli> report -r=false -t pe -c 10 -o tmp/reports -q "malware.family=silverfox"
<cli> report -t android -q "andro.package=com.secure.banking.app" -hc -r=false
<cli> report -t webshell -q "filetype=php&&analysis.md_result=webshell" -hc -r=false
<cli> report -t all -c 10 -r=false -o tmp/reports -q "size=100-200"
<cli> report -h 23f5c4e882ccf9de6abe8e55b3363108d5991159 -r=false -o tmp/hash/reports
# download -h …  only if user explicitly wants the sample
<cli> report -t pe -q "exists=analysis.md_result" -hc -r=false
<cli> upload -f samples.zip -uth=false -bn samples
<cli> icp -q "domain.contains=example" -o tmp/icp
```

Dates: `YYYY/MM/DD-YYYY/MM/DD` from real local clock.

## HTTP

| API | Paths | Ref |
|-----|-------|-----|
| Sample SDK | POST `/ti_sdk/api/sample/{upload,download,report}`, `/ti_sdk/api/icp/info` | [api.md](references/api.md) — also `X-Client-Version: 3.0.0` |
| Threat intel V1 | GET/POST `/ti_platform/api/v1/...` (ip/domain/url/hash/vuln/search/whitelist/security/timeline/weekly) | [api-ti-v1.md](references/api-ti-v1.md) — `X-API-KEY` |

HTTP: resolve key via env → CLI config.json (silent) → ask user.  
CLI ops: prefer existing init. Rate limit 100/min; save under `tmp/`.

## Scripts

Only after soft file check (or user-set `AISTIP_BIN`):

- `scripts/resolve_aistip.ps1` / `.py` — print resolved path  
- `scripts/run_aistip.ps1` / `.py` — run with redaction / `--sleep-ms`  

If missing → ask user; do not run resolve only to scare them with a hard error.

## Version

**1.4.0** — CLI 3.0.5: upload hot/cold (`-uth`) + bucket (`-bn`); `report -t all` cross-type reports.
