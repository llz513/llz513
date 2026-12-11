# Run aistip with redaction, optional rate-limit sleep, UTF-8 console.
# Usage:
#   .\run_aistip.ps1 -Help
#   .\run_aistip.ps1 -- report -t pe -q 'size=100-200' -hc -r=false -o tmp\reports
#   .\run_aistip.ps1 -SleepMs 700 -- report -t pe -q 'size=100-200' -hc -r=false -o tmp\reports
[CmdletBinding(PositionalBinding = $false)]
param(
  [string]$Bin = "",
  [string]$LogDir = "",
  [int]$SleepMs = 0,
  [switch]$NoLog,
  [switch]$PrintArgv,
  [switch]$Help,
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$CliArgs
)

$ErrorActionPreference = "Stop"
try {
  [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
  $OutputEncoding = [System.Text.Encoding]::UTF8
} catch { }

if ($Help) {
  @"
run_aistip.ps1 - run aistip with redaction and safe logging

Usage:
  .\run_aistip.ps1 [-Bin PATH] [-SleepMs N] [-LogDir DIR] [-NoLog] [-PrintArgv] -- <aistip args>

Examples:
  .\run_aistip.ps1 -- help version
  .\run_aistip.ps1 -SleepMs 700 -- report -t pe -q 'size=100-200' -hc -r=false -o tmp\reports

Notes:
  - Set AISTIP_BIN if binary is not under ./bin/<platform>/ or PATH
  - Rate limit is 100 req/min; use -SleepMs 700 between bulk calls
  - Never pass API keys on the chat log; env AISTIP_API_KEY is redacted in logs
"@ | Write-Output
  exit 0
}

$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }

function Protect-Text([string]$text) {
  if ($null -eq $text) { return "" }
  $out = $text
  foreach ($varName in @("AISTIP_API_KEY", "TIP_API_KEY")) {
    $val = [Environment]::GetEnvironmentVariable($varName)
    if ($val) { $out = $out.Replace($val, "***REDACTED***") }
  }
  $out = [regex]::Replace(
    $out,
    "\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
    "***REDACTED***"
  )
  return $out
}

if (-not $CliArgs) { $CliArgs = @() }
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq "--") {
  if ($CliArgs.Count -eq 1) { $CliArgs = @() }
  else { $CliArgs = $CliArgs[1..($CliArgs.Count - 1)] }
}

if ($SleepMs -gt 0) {
  Start-Sleep -Milliseconds $SleepMs
}

try {
  if ($Bin) {
    $binary = $Bin.Trim()
  } else {
    $binary = (& (Join-Path $scriptDir "resolve_aistip.ps1")).ToString().Trim()
  }
} catch {
  Write-Error @"
aistip binary not found.
Fix:
  1) Set env AISTIP_BIN to full path of aistip.exe / aistip
  2) Or place binary at .\bin\windows\aistip.exe (or linux/mac/arm)
  3) Or add aistip to PATH
Details: $($_.Exception.Message)
"@
  exit 127
}

if (-not $binary -or -not (Test-Path -LiteralPath $binary)) {
  Write-Error "resolved binary missing: '$binary'. Set AISTIP_BIN to the full path."
  exit 127
}

if ($CliArgs.Count -eq 0) {
  Write-Error "No aistip arguments. Example: .\run_aistip.ps1 -- help version"
  exit 2
}

$argvShown = Protect-Text ((@($binary) + $CliArgs) -join " ")
if ($PrintArgv) { Write-Host $argvShown }

$started = Get-Date
$ErrorActionPreference = "Continue"
$outputLines = & $binary @CliArgs 2>&1 | ForEach-Object { "$_" }
$code = $LASTEXITCODE
if ($null -eq $code) { $code = 0 }
$text = Protect-Text (($outputLines -join "`n"))
Write-Output $text

# helpful hints on common failures
if ($text -match 'Config file not found') {
  Write-Error "Hint: run init after setting AISTIP_API_KEY: aistip init -k <key> -u https://api.tip.asiainfo-sec.com:443"
}
if ($text -match 'unsupported type webshell') {
  Write-Error "Hint: command shape is valid per skill; this environment rejected webshell. Do not retry-loop (rate limit). Try another type or ask user to enable module."
}
if ($text -match 'Type value invalid') {
  Write-Error "Hint: check -t token (android not andro) and CLI build; upgrade binary if old."
}

if (-not $NoLog) {
  if (-not $LogDir) {
    $LogDir = Join-Path (Get-Location).Path "tmp\logs"
  }
  if ($LogDir -match '^[-/]') {
    $LogDir = Join-Path (Get-Location).Path "tmp\logs"
  }
  New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
  $stamp = $started.ToString("yyyyMMdd_HHmmss")
  $logPath = Join-Path $LogDir ("aistip_{0}_{1}.log" -f $stamp, $code)
  $elapsed = ((Get-Date) - $started).TotalSeconds
  $body = @"
time: $($started.ToString("o"))
elapsed_sec: $([math]::Round($elapsed, 3))
returncode: $code
argv: $argvShown
--- output ---
$text
"@
  [System.IO.File]::WriteAllText($logPath, $body + "`n", [System.Text.UTF8Encoding]::new($false))
}

exit $code
