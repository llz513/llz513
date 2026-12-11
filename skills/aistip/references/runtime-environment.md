# Runtime environment — execute without footguns

Agents must detect the host, then run **calm** preflight. Missing CLI/key is onboarding, not a crash.

**Do not assume the executable file name.** Resolve the real path first (`AISTIP_BIN`, PATH, `./bin/<platform>/…`).  
If missing → ask the user. If present → invoke **that file** for all later commands (whether it is named `aistip`, `tipcli`, or anything else).
---

## 1. Preflight (every OS)

| Step | Action |
|------|--------|
| OS/arch | windows / linux / mac / arm → `./bin/<platform>/` |
| Binary | Soft exists-as-**file** check on `AISTIP_BIN`, PATH, or `./bin/<platform>/aistip(.exe)` |
| If no binary | Ask user: download official build **or** set `AISTIP_BIN` **or** place under `./bin/<platform>/` — then stop |
| **Init state** | See §1.1 — **if already initialized, do not ask for API key** |
| Encoding | UTF-8 (§3) |
| tmp/ | create `tmp/reports` `tmp/downloads` `tmp/icp` `tmp/logs` |
| Smoke | Only after binary exists: `<cli> help version` |
| Rate limit | ≤100/min, ≥700ms |
| Clock | real local time before date queries |

**Do not:** Recurse `$HOME`/Desktop; call Python Store stubs; treat directory `aistip/` as exe; print stack traces before asking the user; **re-prompt API key for customers who already ran `init`**.

### 1.1 Credentials & init detection (mandatory)

Production users often **already initialized** the CLI once. The skill must treat that as ready.

#### Config path = CLI directory only (never global search)

`init` writes **`config.json` in the same directory as the executable** (e.g. `tipcli.exe`, `aistip.exe`):

```text
C:\Tools\tip\tipcli.exe
C:\Tools\tip\config.json      ← look HERE only
C:\Tools\tip\clientID         ← optional
```

```powershell
# ONLY correct pattern after $cli is resolved:
$cfg = Join-Path (Split-Path -Parent $cli) 'config.json'
Test-Path -LiteralPath $cfg -PathType Leaf
```

```bash
cfg="$(dirname "$CLI")/config.json"
test -f "$cfg"
```

| Forbidden | Why |
|-----------|-----|
| `Get-ChildItem C:\ -Recurse -Filter config.json` | Slow, wrong file, secret sprawl |
| Search `$HOME`, Desktop, “TIP”, Program Files blindly | Same |
| Look for config **before** resolving CLI | No anchor directory |
| Multiple random `config.json` candidates | Pick wrong key |

**Rule:** resolve CLI file → **one** sibling `config.json`. Missing → not inited. Do not keep hunting.

| Signal | Meaning |
|--------|---------|
| That sibling `config.json` has non-empty `key` | **Initialized** — CLI ops ready; **do not ask key** |
| Sibling `clientID` only | Not enough; still need `config.json` |
| Env `AISTIP_API_KEY` / `TIP_API_KEY` | Optional; **not required** if sibling config exists |
| Auth error / config missing on live call | env → ask once → `init -k` (writes beside CLI) |

**CLI path (sample library):**

```text
binary OK + config.json ready  →  run commands; NEVER ask for key
binary OK + no config          →  env key? → init -k : else ask user once → init -k
binary missing                 →  ask install/path only (not key first)
```

**HTTP path (ti_sdk / ti_platform):** needs `X-API-KEY` header:

```text
1) env AISTIP_API_KEY / TIP_API_KEY
2) else silently read config.json "key" next to resolved CLI (do not print)
3) else ask user once
```

**Security:**

- Never print full key, never paste `help init` unredacted into chat/logs/commits.  
- Never commit `config.json` / `clientID`.  
- When confirming init to the user: say “已检测到本地已初始化” — not the key value.

**PowerShell — detect init without leaking key:**

```powershell
function Test-AistipInited([string]$CliPath) {
  $cfg = Join-Path (Split-Path -Parent $CliPath) 'config.json'
  if (-not (Test-Path -LiteralPath $cfg -PathType Leaf)) { return $false }
  try {
    $j = Get-Content -LiteralPath $cfg -Raw -Encoding UTF8 | ConvertFrom-Json
    return -not [string]::IsNullOrWhiteSpace([string]$j.key)
  } catch { return (Get-Item -LiteralPath $cfg).Length -gt 20 }
}
# if (Test-AistipInited $cli) { /* ready — no key prompt */ }
```

---

## 2. Soft preflight by shell

### 2.1 Windows PowerShell 5.1 / 7+

```powershell
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try { chcp 65001 | Out-Null } catch {}

$exe = $env:AISTIP_BIN
if (-not $exe) {
  $cand = Join-Path (Get-Location) "bin\windows\aistip.exe"
  if (Test-Path -LiteralPath $cand -PathType Leaf) {
    $exe = (Resolve-Path -LiteralPath $cand).Path
  }
}
if (-not $exe) {
  Write-Host "Please install official aistip for Windows, or set AISTIP_BIN, or place .\bin\windows\aistip.exe"
  # stop — do not call resolve scripts yet
} else {
  New-Item -ItemType Directory -Force -Path tmp\reports,tmp\downloads,tmp\icp | Out-Null
  $cfg = Join-Path (Split-Path -Parent $exe) 'config.json'
  if (-not (Test-Path -LiteralPath $cfg -PathType Leaf)) {
    if (-not $env:AISTIP_API_KEY -and -not $env:TIP_API_KEY) {
      Write-Host "CLI not initialized. Set AISTIP_API_KEY or provide TIP API key once (https://tip.asiainfo-sec.com/), then init -k"
    }
    # else: init -k from env without prompting
  }
  # if config.json exists → already ready; do not ask for key
  & $exe help version
}
```

PowerShell: never bare `help` (aliases to Get-Help). Always `& path\to\aistip.exe help pe`.

### 2.2 Windows cmd.exe

```bat
chcp 65001 >nul
setlocal
if defined AISTIP_BIN (
  set "EXE=%AISTIP_BIN%"
) else if exist "bin\windows\aistip.exe" (
  set "EXE=bin\windows\aistip.exe"
) else (
  echo Please install aistip or set AISTIP_BIN or place bin\windows\aistip.exe
  goto :eof
)
if not exist tmp\reports mkdir tmp\reports
if not exist tmp\downloads mkdir tmp\downloads
if not exist tmp\icp mkdir tmp\icp
"%EXE%" help version
```

### 2.3 Linux x86_64 — bash/zsh

```bash
export LANG="${LANG:-en_US.UTF-8}"
export LC_ALL="${LC_ALL:-$LANG}"

EXE="${AISTIP_BIN:-}"
if [ -z "$EXE" ] && [ -f "./bin/linux/aistip" ]; then EXE="./bin/linux/aistip"; fi
if [ -z "$EXE" ] && command -v aistip >/dev/null 2>&1; then EXE="$(command -v aistip)"; fi

if [ -z "$EXE" ] || [ ! -f "$EXE" ]; then
  echo "Please install official aistip for Linux x64, or export AISTIP_BIN=/path/to/aistip, or place ./bin/linux/aistip"
else
  chmod +x "$EXE" 2>/dev/null || true
  mkdir -p tmp/reports tmp/downloads tmp/icp
  if [ -z "${AISTIP_API_KEY:-}${TIP_API_KEY:-}" ]; then
    echo "Please set AISTIP_API_KEY or provide your TIP API key"
  fi
  "$EXE" help version
fi
```

### 2.4 Linux ARM / aarch64 — bash/zsh

Same as Linux, but prefer `./bin/arm/aistip` (then linux as fallback only if user says so):

```bash
EXE="${AISTIP_BIN:-}"
if [ -z "$EXE" ] && [ -f "./bin/arm/aistip" ]; then EXE="./bin/arm/aistip"; fi
if [ -z "$EXE" ] && [ -f "./bin/linux/aistip" ]; then EXE="./bin/linux/aistip"; fi
# ... same missing-bin message with platform=arm ...
```

### 2.5 macOS — bash/zsh

```bash
export LANG="${LANG:-en_US.UTF-8}"
EXE="${AISTIP_BIN:-}"
if [ -z "$EXE" ] && [ -f "./bin/mac/aistip" ]; then EXE="./bin/mac/aistip"; fi
if [ -z "$EXE" ] && command -v aistip >/dev/null 2>&1; then EXE="$(command -v aistip)"; fi

if [ -z "$EXE" ] || [ ! -f "$EXE" ]; then
  echo "Please install official aistip for macOS, or export AISTIP_BIN=/path/to/aistip, or place ./bin/mac/aistip"
  echo "If Gatekeeper blocks: xattr -d com.apple.quarantine /path/to/aistip"
else
  chmod +x "$EXE" 2>/dev/null || true
  mkdir -p tmp/reports tmp/downloads tmp/icp
  "$EXE" help version
fi
```

---

## 3. Encoding

### Windows

```powershell
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
chcp 65001 | Out-Null
```

```bat
chcp 65001 >nul
```

JSON HTTP bodies: UTF-8 **without BOM** files + `curl --data-binary @file`.

### Unix

```bash
export LANG=en_US.UTF-8   # or zh_CN.UTF-8
export LC_ALL="$LANG"
```

Non-ASCII ICP queries need a UTF-8 locale.

---

## 4. Binary resolve (scripts)

Order (must match `scripts/resolve_aistip.*`):

1. `AISTIP_BIN` / `AISTIP_PATH` (must be a **file** named `aistip` / `aistip.exe`)  
2. `PATH`  
3. **cwd only** `./bin/<platform>/`  
4. Parent walk **only if** `AISTIP_ALLOW_PARENT_BIN=1`

**Reject directories** named `aistip`.

### Forbidden

- `find $HOME` / `Get-ChildItem $HOME -Recurse` for binaries  
- Sibling product trees without user-set `AISTIP_BIN`  
- Using resolve output that is not a regular file  

---

## 5. Quoting (all shells)

**Product compact `-q`:** no spaces around `&&`; no inner quotes on values.

```text
aistip report -t pe -q "analysis.result_infos=malicious Huorong&&analysis.result_infos=undetected Tencent" -hc -r=false
```

| Shell | Notes |
|-------|--------|
| PowerShell | Entire query one argument; do not leave `&&` unquoted (statement separator) |
| bash/zsh | Double-quote the query; `&&` inside quotes is fine |
| cmd | Double-quote the query |

Flag order details: [cli-flag-order.md](cli-flag-order.md).

---

## 6. Paths

- Create out dirs before `-o`  
- Prefer `tmp/` under cwd  
- Absolute paths when cwd unclear  
- Never out/log dirs named like flags (`-q`, `-t`)  

---

## 7. Tooling

| Tool | Note |
|------|------|
| Python on Windows | May be Store stub — do not require it for preflight |
| Skill runners | `.ps1` and `.py`; call **after** soft bin check |
| curl | Prefer `curl.exe` on Windows |
| Network | `api.tip.asiainfo-sec.com:443` |

---

## 8. Error recovery

| Symptom | Action |
|---------|--------|
| No binary | Calm install/path request |
| Config file not found | Only check **CLI dir**; then env key or ask once → `init -k` |
| Agent searches whole disk for config.json | **Bug** — stop; use `dirname(CLI)/config.json` only |
| Config exists beside CLI but agent still asks key | **Bug** — stop; use existing init |
| HTTP 401 invalid key | Re-init or new key; do not loop |
| `-h` as help | use `aistip help` |
| `-hc`/`-h` with `-c` | remove `-c` |
| Mass REJECT | rate limit → slow down |
| Mojibake | fix UTF-8; retry |
| PS Get-Help | `aistip help pe` via call operator / full path |
| `unsupported type webshell` | explain once; no retry loop |

---

## 9. Quality bar

A good run does **not**: ignore OS, scare users on missing CLI, invent paths, burst 100/min, or invent field names.
