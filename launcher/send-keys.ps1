param([Parameter(Mandatory=$true)][string]$Payload)

# 入参：base64(UTF8) 的 JSON { text, enter }
# 动作：写剪贴板 → 强制激活 DSH（P/Invoke 破前台锁）→ 校验前台 → Ctrl+V → (可选)Enter
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms

$json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Payload))
$o = $json | ConvertFrom-Json
Set-Clipboard -Value ([string]$o.text)

$p = Get-Process | Where-Object { $_.ProcessName -eq 'DeepSeek Harness' -and $_.MainWindowHandle -ne 0 } | Select-Object -First 1
if (-not $p) {
  Write-Output '{"ok":false,"err":"DSH window not found; text is on clipboard"}'
  exit 0
}
$hwnd = $p.MainWindowHandle

$sig = @'
using System;
using System.Runtime.InteropServices;
public class W32 {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint a, uint b, bool f);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
  [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
}
'@
if (-not ('W32' -as [type])) { Add-Type -TypeDefinition $sig }

function Force-Foreground([IntPtr]$h) {
  if ([W32]::IsIconic($h)) { [W32]::ShowWindow($h, 9) | Out-Null }   # SW_RESTORE
  # Alt tap to release the foreground lock
  [W32]::keybd_event(0x12, 0, 0, [UIntPtr]::Zero)
  [W32]::keybd_event(0x12, 0, 2, [UIntPtr]::Zero)
  Start-Sleep -Milliseconds 60
  $fg = [W32]::GetForegroundWindow()
  $myTid = [W32]::GetCurrentThreadId()
  $pidTmp = 0
  $fgTid = [W32]::GetWindowThreadProcessId($fg, [ref]$pidTmp)
  $attached = $false
  if ($fgTid -ne 0 -and $fgTid -ne $myTid) { $attached = [W32]::AttachThreadInput($myTid, $fgTid, $true) }
  [W32]::BringWindowToTop($h) | Out-Null
  [W32]::SetForegroundWindow($h) | Out-Null
  if ($attached) { [W32]::AttachThreadInput($myTid, $fgTid, $false) | Out-Null }
  Start-Sleep -Milliseconds 250
  return ([W32]::GetForegroundWindow() -eq $h)
}

$fgOk = Force-Foreground $hwnd
if (-not $fgOk) {
  [W32]::SetForegroundWindow($hwnd) | Out-Null
  Start-Sleep -Milliseconds 300
  $fgOk = ([W32]::GetForegroundWindow() -eq $hwnd)
}

if (-not $fgOk) {
  Write-Output '{"ok":false,"err":"DSH window cannot take foreground; text is on clipboard, press Ctrl+V + Enter in DSH"}'
  exit 0
}

[System.Windows.Forms.SendKeys]::SendWait('^v')
Start-Sleep -Milliseconds 200
if ($o.enter) { [System.Windows.Forms.SendKeys]::SendWait('{ENTER}') }
Start-Sleep -Milliseconds 120
Write-Output ('{"ok":true,"pid":' + $p.Id + '}')
