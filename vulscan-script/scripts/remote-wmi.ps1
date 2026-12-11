$ErrorActionPreference = "Stop"
$sec = ConvertTo-SecureString '1qaz@WSX' -AsPlainText -Force
$global:cred83 = New-Object System.Management.Automation.PSCredential('administrator', $sec)
$global:target83 = '10.22.16.83'

function Invoke-Remote83 {
    param([Parameter(Mandatory=$true)][string]$ScriptText, [int]$TimeoutSec = 120)
    $bytes = [Text.Encoding]::Unicode.GetBytes($ScriptText)
    $enc = [Convert]::ToBase64String($bytes)
    $cmdline = "powershell -NoProfile -WindowStyle Hidden -EncodedCommand $enc"
    $r = Invoke-WmiMethod -ComputerName $global:target83 -Credential $global:cred83 `
        -Class Win32_Process -Name Create -ArgumentList $cmdline
    if ($r.ReturnValue -ne 0) { throw "Win32_Process.Create failed: $($r.ReturnValue)" }
    $procId = $r.ProcessId
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 2
        $p = Get-WmiObject -ComputerName $global:target83 -Credential $global:cred83 `
            -Class Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
        if (-not $p) { return }
    }
    throw "remote process $procId timeout"
}

function Read-RemoteReg83 {
    param([string]$ValueName)
    $HKLM = 2147483650
    $res = Invoke-WmiMethod -ComputerName $global:target83 -Credential $global:cred83 `
        -Namespace "root\default" -Class StdRegProv -Name GetStringValue `
        -ArgumentList $HKLM, "SOFTWARE", $ValueName -ErrorAction Stop
    if ($res.ReturnValue -ne 0 -or -not $res.sValue) { return $null }
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($res.sValue))
}

function Write-RemoteReg83 {
    param([string]$ValueName, [string]$Text)
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text))
    $reg = Get-WmiObject -ComputerName $global:target83 -Credential $global:cred83 `
        -Namespace "root\default" -Class StdRegProv -ErrorAction Stop
    $HKLM = 2147483650
    $null = $reg.SetStringValue($HKLM, "SOFTWARE", $ValueName, $b64)
}

function Run-Python83 {
    param([string]$PyScript, [string]$Tag)
    $py = 'C:\Program Files (x86)\AsiaInfo Security\CloudOne Agent\SafeDogUpdateCenter\python.exe'
    $script = @"
`$out = & '$py' '$PyScript' 2>&1 | Out-String
Set-ItemProperty -Path 'HKLM:\SOFTWARE' -Name 'ScanOut83_$Tag' -Value ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(`$out)))
"@
    Invoke-Remote83 -ScriptText $script -TimeoutSec 300
    Read-RemoteReg83 -ValueName "ScanOut83_$Tag"
}
