# Replace binaries and tray persistence without wiping enrollment.
param([string]$PackageUrl = 'http://192.168.122.1:8765')

$ErrorActionPreference = 'Stop'
$src = 'C:\Windows\Temp\SWG-Agent-Windows'
$dir = 'C:\Program Files\AI-SWG'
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
# As Install-SWG-Agent.ps1: with it next to the new binaries, an agent enrolled before the
# appliance pin takes its pin at the next service start. Without it the agent stays "needs agent
# update". Never a key left in $src by an earlier run: only the one this package carries.
$boxKeyName = 'box-public-key.pem'
Remove-Item -LiteralPath (Join-Path $src $boxKeyName) -Force -ErrorAction SilentlyContinue
try {
  Invoke-WebRequest -Uri ($PackageUrl.TrimEnd('/') + '/' + $boxKeyName) -OutFile (Join-Path $src $boxKeyName) -UseBasicParsing
} catch {}
$leafName = 'codesign-leaf.crt'
try {
  Invoke-WebRequest -Uri ($PackageUrl.TrimEnd('/') + '/' + $leafName) -OutFile (Join-Path $src $leafName) -UseBasicParsing
} catch {}

# F-117: refuse replacing a newer installed agent with an older package (SWG-Agent.version).
. (Join-Path $src 'SWG-Agent-Common.ps1')
$verName = 'SWG-Agent.version'
try {
  Invoke-WebRequest -Uri ($PackageUrl.TrimEnd('/') + '/' + $verName) -OutFile (Join-Path $src $verName) -UseBasicParsing
} catch {}
Assert-SWGAgentNotDowngrade -IncomingDir $src -InstalledDir $dir

Get-Process SWG-Agent, SWG-Agent-CLI, pilot-tray -ErrorAction SilentlyContinue |
  Stop-Process -Force -ErrorAction SilentlyContinue
$svc = Get-Service SWGAgent -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') {
  sc.exe stop SWGAgent | Out-Null
  Start-Sleep -Seconds 2
}

New-Item -ItemType Directory -Force -Path $dir | Out-Null
foreach ($f in $files) {
  Copy-Item -Force (Join-Path $src $f) (Join-Path $dir $f)
}
if (Test-Path (Join-Path $src $boxKeyName)) {
  Copy-Item -Force (Join-Path $src $boxKeyName) (Join-Path $dir $boxKeyName)
} elseif (Test-Path (Join-Path $dir $boxKeyName)) {
  Write-Host "This package has no ${boxKeyName}: the one already installed in $dir is kept."
} else {
  Write-Warning "This package has no ${boxKeyName}: the agent is not pinned and the appliance shows it as 'needs agent update'. Update from a bundle downloaded from the Admin UI."
}
if (Test-Path (Join-Path $src $leafName)) {
  Copy-Item -Force (Join-Path $src $leafName) (Join-Path $dir $leafName)
  certutil -addstore -f TrustedPublisher (Join-Path $dir $leafName) | Out-Null
}

. (Join-Path $dir 'SWG-Agent-Common.ps1')
$exe = Join-Path $dir 'SWG-Agent.exe'
$svcExe = Join-Path $dir 'SWG-Agent-Service.exe'
if (-not (Get-Service SWGAgent -ErrorAction SilentlyContinue)) {
  Install-SWGWindowsService -BinPath $svcExe
} else {
  Set-SWGServiceFailureActions -Name SWGAgent
  sc.exe start SWGAgent | Out-Null
  Start-Sleep -Seconds 2
}
# F-117: stamp the install dir once every file is copied and the service is back (not
# mid-copy). The tray is a per-user UI step that cannot start without a desktop (WinRM, Intune,
# SYSTEM), so the downgrade guard must not depend on it (same order as Install-SWG-Agent.ps1).
if (Test-Path -LiteralPath (Join-Path $src $verName)) {
  Copy-Item -Force (Join-Path $src $verName) (Join-Path $dir $verName)
}
Register-SWGTrayLogonTask -AgentExe $exe
New-SWGAgentShortcuts -AgentExe $exe
# W7: run over WinRM or as SYSTEM (session 0), often with nobody logged on: no desktop here. Then
# the tray step never throws (the logon task starts the tray in a logged-on user's session, or at
# the next logon) and the readiness check does not need the tray. Interactive runs are unchanged.
$unattended = Get-SWGUnattendedReason
if ($unattended) {
  Start-SWGTrayUnattended -AgentExe $exe | Out-Null
} else {
  Start-SWGTrayNow -AgentExe $exe | Out-Null
}
$ready = Test-SWGAgentReady -TrayOptional:([bool]$unattended)
Write-SWGAgentReady $ready
Write-Output UPDATE_DONE
