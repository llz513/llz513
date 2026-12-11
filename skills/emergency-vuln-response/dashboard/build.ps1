# build.ps1 — 扫描 runs/*/state.json，生成 dashboard.html（YG 工作流作战指挥台）
# 用法：cd E:\AI-应急响应\skills\emergency-vuln-response\dashboard; .\build.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent          # E:\AI-应急响应\skills\emergency-vuln-response
$runsDir = Join-Path $root 'runs'
$tplPath = Join-Path $PSScriptRoot 'template.html'
$outPath = Join-Path $PSScriptRoot 'dashboard.html'

$runs = @()
if (Test-Path $runsDir) {
  foreach ($d in (Get-ChildItem $runsDir -Directory -ErrorAction SilentlyContinue)) {
    $sf = Join-Path $d.FullName 'state.json'
    if (Test-Path $sf) {
      try {
        $obj = Get-Content $sf -Raw -Encoding UTF8 | ConvertFrom-Json
        $obj | Add-Member -NotePropertyName 'dir' -NotePropertyValue $d.Name -Force
        $runs += $obj
      } catch {
        Write-Warning "跳过损坏的 state.json：$sf（$($_.Exception.Message)）"
      }
    }
  }
}

# 单元素数组防解包：外层强制数组序列化
$json = if ($runs.Count -eq 0) { '[]' } else { '[' + (($runs | ForEach-Object { $_ | ConvertTo-Json -Depth 6 -Compress }) -join ',') + ']' }

$tpl = Get-Content $tplPath -Raw -Encoding UTF8
$tpl = $tpl.Replace('"__RUNS__"', $json).Replace('__BUILD_TIME__', (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Set-Content $outPath -Value $tpl -Encoding UTF8
Write-Host "已生成：$outPath（任务数 $($runs.Count)）"
