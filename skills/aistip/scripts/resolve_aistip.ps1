# Resolve aistip binary. Skill-local. cwd-scoped (no parent-tree walk).
# Usage: .\resolve_aistip.ps1 [-ExplicitBin PATH] [-Help]
[CmdletBinding(PositionalBinding = $false)]
param(
  [string]$ExplicitBin = "",
  [switch]$Help
)

$ErrorActionPreference = "Stop"

if ($Help) {
  @"
resolve_aistip.ps1 - print absolute path to aistip binary

Search order (default):
  1) -ExplicitBin
  2) env AISTIP_BIN / AISTIP_PATH (must be a file)
  3) PATH (aistip.exe / aistip)
  4) .\bin\<platform>\aistip(.exe) under cwd only
  5) If AISTIP_ALLOW_PARENT_BIN=1: walk parents for bin\<platform>\ (opt-in)

Never returns a directory. Never scans `$HOME` / Desktop.

Examples:
  .\resolve_aistip.ps1
  .\resolve_aistip.ps1 -ExplicitBin C:\tools\aistip.exe
"@ | Write-Output
  exit 0
}

function Test-AistipFile([string]$Path) {
  if (-not $Path) { return $false }
  if (-not (Test-Path -LiteralPath $Path)) { return $false }
  $item = Get-Item -LiteralPath $Path -Force
  if ($item.PSIsContainer) { return $false }
  $name = $item.Name.ToLowerInvariant()
  if ($name -ne "aistip.exe" -and $name -ne "aistip") { return $false }
  return $true
}

function Platform-Folder {
  if ($env:OS -match "Windows" -or [System.Environment]::OSVersion.Platform -eq "Win32NT") {
    return "windows"
  }
  return "windows"
}

try {
  if ($ExplicitBin) {
    if (-not (Test-AistipFile $ExplicitBin)) {
      throw "ExplicitBin is not a usable aistip file: $ExplicitBin"
    }
    Write-Output (Resolve-Path -LiteralPath $ExplicitBin).Path
    exit 0
  }

  foreach ($key in @("AISTIP_BIN", "AISTIP_PATH")) {
    $val = [Environment]::GetEnvironmentVariable($key)
    if ($val) {
      if (-not (Test-AistipFile $val)) {
        throw "$key is set but is not a file named aistip/aistip.exe: $val"
      }
      Write-Output (Resolve-Path -LiteralPath $val).Path
      exit 0
    }
  }

  # PATH before local bin (matches runtime-environment.md)
  foreach ($name in @("aistip.exe", "aistip")) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd -and (Test-AistipFile $cmd.Source)) {
      Write-Output $cmd.Source
      exit 0
    }
  }

  $cwd = (Get-Location).Path
  $plat = Platform-Folder
  $localCandidates = @(
    (Join-Path $cwd "bin\$plat\aistip.exe"),
    (Join-Path $cwd "bin\$plat\aistip"),
    (Join-Path $cwd "bin\windows\aistip.exe"),
    (Join-Path $cwd "bin\linux\aistip"),
    (Join-Path $cwd "bin\mac\aistip"),
    (Join-Path $cwd "bin\arm\aistip")
  )
  foreach ($cand in $localCandidates) {
    if (Test-AistipFile $cand) {
      Write-Output (Resolve-Path -LiteralPath $cand).Path
      exit 0
    }
  }

  # Opt-in parent walk only
  if ($env:AISTIP_ALLOW_PARENT_BIN -eq "1") {
    $cur = $cwd
    for ($i = 0; $i -lt 4; $i++) {
      foreach ($pl in @("windows", "linux", "mac", "arm")) {
        foreach ($name in @("aistip.exe", "aistip")) {
          $cand = Join-Path $cur "bin\$pl\$name"
          if (Test-AistipFile $cand) {
            Write-Output (Resolve-Path -LiteralPath $cand).Path
            exit 0
          }
        }
      }
      $parent = Split-Path -Parent $cur
      if (-not $parent -or $parent -eq $cur) { break }
      $cur = $parent
    }
  }

  throw "aistip binary not found under AISTIP_BIN, PATH, or .\bin\<platform>\"
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  [Console]::Error.WriteLine(@"

Fix (pick one):
  1) `$env:AISTIP_BIN = 'C:\full\path\aistip.exe'`
  2) Place official CLI at .\bin\windows\aistip.exe (or linux/mac/arm)
  3) Add aistip to PATH
Do NOT search HOME/Desktop/sibling repos for aistip.exe.
"@)
  exit 1
}
