# Remove SWG Agent service, tray, shortcuts, and Program Files copy.
# State under ProgramData is kept unless -PurgeState.
param(
  [switch]$PurgeState
)

$ErrorActionPreference = 'Stop'
$common = Join-Path $PSScriptRoot 'SWG-Agent-Common.ps1'
if (Test-Path (Join-Path 'C:\Program Files\AI-SWG' 'SWG-Agent-Common.ps1')) {
  $common = Join-Path 'C:\Program Files\AI-SWG' 'SWG-Agent-Common.ps1'
}
. $common

if (-not (Test-SWGAdmin)) {
  throw 'Run Uninstall-SWG-Agent.bat as Administrator.'
}

Get-Process -Name SWG-Agent, SWG-Agent-Service, SWG-Agent-CLI, pilot-tray -ErrorAction SilentlyContinue |
  Stop-Process -Force -ErrorAction SilentlyContinue

$svc = Get-Service -Name 'SWGAgent' -ErrorAction SilentlyContinue
if ($svc) {
  if ($svc.Status -eq 'Running') {
    & sc.exe stop SWGAgent | Out-Null
    Start-Sleep -Seconds 2
  }
  & sc.exe delete SWGAgent | Out-Null
}

cmd /c "schtasks /Delete /TN `"SWG Agent`" /F >nul 2>&1"
cmd /c "schtasks /Delete /TN `"SWG Agent Tray`" /F >nul 2>&1"
cmd /c "schtasks /Delete /TN `"AI-SWG Pilot Tray`" /F >nul 2>&1"
Unregister-ScheduledTask -TaskName 'SWG Lab Proxy' -Confirm:$false -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SWG-Agent' -ErrorAction SilentlyContinue

Remove-SWGAgentShortcuts

# Soft anti-bypass: remove Amastan Windows Firewall rules if present.
foreach ($name in @(
  'Amastan-SWG-AllowApplianceTCP',
  'Amastan-SWG-AllowDNS-UDP',
  'Amastan-SWG-AllowDNS-TCP',
  'Amastan-SWG-BlockHTTP',
  'Amastan-SWG-BlockHTTPS',
  'Amastan-SWG-BlockDNS-UDP',
  'Amastan-SWG-BlockDNS-TCP',
  'Amastan-SWG-BlockHTTP-v6',
  'Amastan-SWG-BlockHTTPS-v6',
  'Amastan-SWG-BlockDNS-UDP-v6',
  'Amastan-SWG-BlockDNS-TCP-v6'
)) {
  cmd /c "netsh advfirewall firewall delete rule name=`"$name`" >nul 2>&1"
}
Remove-Item -Path 'HKLM:\SOFTWARE\AI-SWG\Firewall' -Recurse -Force -ErrorAction SilentlyContinue

$dir = Get-SWGInstallDir
if (Test-Path $dir) {
  Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($PurgeState) {
  $state = Get-SWGStateDir
  if (Test-Path $state) {
    Remove-Item -LiteralPath $state -Recurse -Force -ErrorAction SilentlyContinue
  }
}

Write-Host 'SWG Agent uninstalled.' -ForegroundColor Green
if (-not $PurgeState) {
  Write-Host 'Enrollment state kept in C:\ProgramData\AI-SWG\pilot (use -PurgeState to wipe).'
}
