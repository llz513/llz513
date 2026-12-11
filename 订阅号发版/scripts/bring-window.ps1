param([Parameter(Mandatory=$true)][string]$TitleLike)

# 把标题匹配的窗口强制带到前台，并让任务栏闪烁（前台锁场景下最有效）
$ErrorActionPreference = 'SilentlyContinue'
$sig = @'
using System;
using System.Runtime.InteropServices;
public class W32Bring {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint a, uint b, bool f);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
  [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool FlashWindowEx(ref FLASHWINFO fwi);
  public struct FLASHWINFO { public uint cbSize; public IntPtr hwnd; public uint dwFlags; public uint uCount; public uint dwTimeout; }
}
'@
if (-not ('W32Bring' -as [type])) { Add-Type -TypeDefinition $sig }

$targets = Get-Process | Where-Object { $_.MainWindowTitle -like "*$TitleLike*" -and $_.MainWindowHandle -ne 0 }
if (-not $targets) { Write-Output '{"ok":false,"err":"window-not-found"}'; exit 0 }

$t = $targets | Select-Object -First 1
$h = $t.MainWindowHandle
if ([W32Bring]::IsIconic($h)) { [W32Bring]::ShowWindow($h, 9) | Out-Null }
# Alt 敲一下解除前台锁
[W32Bring]::keybd_event(0x12, 0, 0, [UIntPtr]::Zero)
[W32Bring]::keybd_event(0x12, 0, 2, [UIntPtr]::Zero)
Start-Sleep -Milliseconds 60
$fg = [W32Bring]::GetForegroundWindow()
$tmp = 0
$fgTid = [W32Bring]::GetWindowThreadProcessId($fg, [ref]$tmp)
$myTid = [W32Bring]::GetCurrentThreadId()
$att = $false
if ($fgTid -ne 0 -and $fgTid -ne $myTid) { $att = [W32Bring]::AttachThreadInput($myTid, $fgTid, $true) }
[W32Bring]::BringWindowToTop($h) | Out-Null
[W32Bring]::SetForegroundWindow($h) | Out-Null
if ($att) { [W32Bring]::AttachThreadInput($myTid, $fgTid, $false) | Out-Null }

# 任务栏闪烁 5 次，防止仍被其它置顶窗口遮挡时用户看不到
$fwi = New-Object W32Bring+FLASHWINFO
$fwi.cbSize = [System.Runtime.InteropServices.Marshal]::SizeOf($fwi)
$fwi.hwnd = $h
$fwi.dwFlags = 3   # FLASHW_ALL
$fwi.uCount = 5
$fwi.dwTimeout = 0
[W32Bring]::FlashWindowEx([ref]$fwi) | Out-Null

Start-Sleep -Milliseconds 200
$isFg = ([W32Bring]::GetForegroundWindow() -eq $h)
Write-Output ('{"ok":true,"pid":' + $t.Id + ',"foreground":' + $isFg.ToString().ToLower() + '}')
