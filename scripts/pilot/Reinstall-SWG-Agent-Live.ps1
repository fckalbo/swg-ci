# Copied to WIN11-01 and run via a short WinRM command.
# P3 ENROL-CODE-PS-EVENTLOG: the enrolment code comes in SWG_ENROLL_CODE, never as -Code (the Windows
# PowerShell event log records powershell.exe's command line for every user of the PC to read).
param(
  [string]$Code,
  [Parameter(Mandatory = $true)][string]$Server,
  [string]$PackageUrl = 'http://192.168.122.1:8765'
)

$ErrorActionPreference = 'Stop'
if ($PSBoundParameters.ContainsKey('Code')) {
  throw '-Code is refused and nothing was sent: a code on the PowerShell command line is written to the Windows PowerShell event log, which every user of this PC can read. Revoke that code in the Admin UI, then enrol with a new one passed in SWG_ENROLL_CODE.'
}
$enrolCode = $env:SWG_ENROLL_CODE
Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue
if (-not $enrolCode) {
  throw 'No enrolment code: set SWG_ENROLL_CODE for this run.'
}
$src = 'C:\Windows\Temp\SWG-Agent-Windows'
New-Item -ItemType Directory -Force -Path $src | Out-Null
$files = @(
  'SWG-Agent.exe', 'SWG-Agent-Service.exe', 'SWG-Agent-CLI.exe', 'SWG-Agent.cmd',
  'SWG-Agent-Common.ps1', 'ca.crt', 'Install-SWG-Agent.ps1', 'Install-SWG-Agent.bat',
  'Enroll-SWG-Agent.ps1', 'Enroll-SWG-Agent.bat', 'Uninstall-SWG-Agent.ps1',
  'Uninstall-SWG-Agent.bat', 'Setup-SWG-Agent.ps1', 'Setup-SWG-Agent.bat',
  'Apply-SWG-Lab-Proxy.ps1', 'Start-SWG-Tray.bat', 'Fix-SWG-Lab-Now.bat'
)
foreach ($f in $files) {
  Invoke-WebRequest -Uri ($PackageUrl.TrimEnd('/') + '/' + $f) -OutFile (Join-Path $src $f) -UseBasicParsing
}
# The appliance key the agent pins at enrolment. It comes from a bundle downloaded from the Admin
# UI; without it Install warns and enrol is refused.
try {
  Invoke-WebRequest -Uri ($PackageUrl.TrimEnd('/') + '/box-public-key.pem') -OutFile (Join-Path $src 'box-public-key.pem') -UseBasicParsing
} catch {}

if (Test-Path 'C:\Program Files\AI-SWG\Uninstall-SWG-Agent.ps1') {
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Program Files\AI-SWG\Uninstall-SWG-Agent.ps1' -PurgeState
} else {
  Get-Process SWG-Agent, pilot-tray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  $old = Get-Service SWGAgent -ErrorAction SilentlyContinue
  if ($old) { sc.exe stop SWGAgent | Out-Null; sc.exe delete SWGAgent | Out-Null }
}

powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $src 'Install-SWG-Agent.ps1') -Source $src
# P3 ENROL-CODE-PS-EVENTLOG: the code goes to Enroll-SWG-Agent.ps1 in its environment, never as -Code.
$env:SWG_ENROLL_CODE = $enrolCode
try {
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $src 'Enroll-SWG-Agent.ps1') -Server $Server
} finally {
  Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue
  $enrolCode = $null
}

$exe = 'C:\Program Files\AI-SWG\SWG-Agent.exe'
Get-Process SWG-Agent -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400
New-Item -ItemType Directory -Force -Path 'C:\ProgramData\AI-SWG\pilot\user' | Out-Null
Set-Content -Path 'C:\ProgramData\AI-SWG\pilot\user\open-ui' -Value 'open' -Encoding ascii

$started = @()
Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'" | ForEach-Object {
  $own = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
  if (-not $own.User) { return }
  $uid = $own.Domain + '\' + $own.User
  if ($started -contains $uid) { return }
  $started += $uid
  Unregister-ScheduledTask -TaskName 'SWG-Tray-Now' -Confirm:$false -ErrorAction SilentlyContinue
  $act = New-ScheduledTaskAction -Execute $exe -WorkingDirectory 'C:\Program Files\AI-SWG'
  $pr = New-ScheduledTaskPrincipal -UserId $uid -LogonType Interactive -RunLevel Limited
  $st = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
  try {
    Register-ScheduledTask -TaskName 'SWG-Tray-Now' -Action $act -Principal $pr -Settings $st -Force | Out-Null
    Start-ScheduledTask -TaskName 'SWG-Tray-Now'
    Write-Output ("TRAY_TASK=" + $uid)
  } catch {
    Write-Output ("TRAY_TASK_FAIL=" + $uid + " " + $_.Exception.Message)
  }
}
Start-Sleep -Seconds 4
if (-not (Get-Process SWG-Agent -ErrorAction SilentlyContinue)) {
  Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList ('"' + $exe + '"')
  Start-Sleep -Seconds 3
}

$svc = Get-Service SWGAgent -ErrorAction SilentlyContinue
$procs = Get-Process SWG-Agent -ErrorAction SilentlyContinue
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
Write-Output ("SERVICE=" + $(if ($svc) { $svc.Status } else { 'missing' }))
Write-Output ("TRAY=" + $(if ($procs) { 'running' } else { 'missing' }))
Write-Output ("PROXY=" + $inet.ProxyEnable + " " + $inet.ProxyServer)
$env:PILOT_STATE_DIR = 'C:\ProgramData\AI-SWG\pilot'
& 'C:\Program Files\AI-SWG\SWG-Agent-CLI.exe' status
Write-Output INSTALL_DONE
