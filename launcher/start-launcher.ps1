# start-launcher.ps1 — 一键启动任务启动台
# 行为：检测端口 → 未监听则后台起 node server.mjs → 打开浏览器
# 2026-12-11：全部改为相对本脚本所在目录（launcher\），项目整体搬到任何位置都能直接双击运行。
$ErrorActionPreference = 'Stop'
$port = if ($env:LAUNCHER_PORT) { [int]$env:LAUNCHER_PORT } else { 18081 }
$here = $PSScriptRoot                      # <项目根>\launcher
$server = Join-Path $here 'server.mjs'

# node：先看环境变量，再查 PATH，最后试常见安装目录（都不写死用户名）
$node = $env:LAUNCHER_NODE
if (-not $node) {
  $cmd = Get-Command node.exe -ErrorAction SilentlyContinue
  if ($cmd) { $node = $cmd.Source }
}
if (-not $node) {
  foreach ($c in @("$env:ProgramFiles\nodejs\node.exe", "${env:ProgramFiles(x86)}\nodejs\node.exe", "$env:LOCALAPPDATA\Programs\nodejs\node.exe")) {
    if ($c -and (Test-Path $c)) { $node = $c; break }
  }
}
if (-not $node -or -not (Test-Path $node)) { throw '找不到 node.exe：请安装 Node.js 或设置环境变量 LAUNCHER_NODE' }

$listening = $false
try {
  $c = New-Object System.Net.Sockets.TcpClient
  $c.Connect('127.0.0.1', $port)
  $listening = $true
  $c.Close()
} catch { $listening = $false }

if (-not $listening) {
  Start-Process -FilePath $node -ArgumentList "`"$server`"" -WindowStyle Hidden -WorkingDirectory $here
  $ok = $false
  for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Milliseconds 250
    try { $t = New-Object System.Net.Sockets.TcpClient; $t.Connect('127.0.0.1', $port); $t.Close(); $ok = $true; break } catch { }
  }
  if (-not $ok) { throw '启动台后端 10 秒内未就绪，检查 node 进程与 server.mjs 报错' }
}

Start-Process "http://127.0.0.1:$port/"
Write-Host "任务启动台已就绪：http://127.0.0.1:$port/"
