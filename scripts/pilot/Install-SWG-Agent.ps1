# Install SWG Agent from this folder (run as Administrator).
# Copies binaries, trusts CA, registers SWGAgent, starts tray, and writes the Win11 proxy when the
# package names the appliance's data gateway (appliance.json); otherwise the agent sets it once enrolled.
# Does NOT enroll - run Enroll-SWG-Agent or the Setup wizard next.
param(
  [string]$Source = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'
$Source = (Resolve-Path -LiteralPath $Source).Path
. (Join-Path $Source 'SWG-Agent-Common.ps1')

if (-not (Test-SWGAdmin)) {
  throw 'Run Install-SWG-Agent.bat as Administrator.'
}

$dir = Get-SWGInstallDir
$stateDir = Get-SWGStateDir
$files = @(
  'SWG-Agent.exe',
  'SWG-Agent-Service.exe',
  'SWG-Agent-CLI.exe',
  'SWG-Agent.cmd',
  'SWG-Agent-Common.ps1',
  'ca.crt',
  'box-public-key.pem',
  'appliance.json',
  'codesign-leaf.crt',
  'Apply-SWG-Lab-Proxy.ps1',
  'Enroll-SWG-Agent.ps1',
  'Enroll-SWG-Agent.bat',
  'Uninstall-SWG-Agent.ps1',
  'Uninstall-SWG-Agent.bat',
  'Setup-SWG-Agent.ps1',
  'Setup-SWG-Agent.bat',
  'Start-SWG-Tray.bat'
)

# F-117: refuse installing an older package over a newer install (SWG-Agent.version).
Assert-SWGAgentNotDowngrade -IncomingDir $Source -InstalledDir $dir

# B9: over a running agent the copy fails (files in use). Stop the service, tray and CLI first;
# refuse before copying anything if one of them will not stop. The service starts again below.
Stop-SWGAgentBeforeCopy

New-Item -ItemType Directory -Force -Path $dir, $stateDir | Out-Null
# W6F-INSTALL-R5 (F-227): lock the state folder before anything writes state.json (install-ca below,
# then the enrolment): SYSTEM and Administrators write, Users read; the tray's own files go in its
# 'user' subfolder. The MSI runs this script too (SwgInstall).
Protect-SWGStateDir
foreach ($f in $files) {
  $src = Join-Path $Source $f
  if (-not (Test-Path $src)) {
    if ($f -in @('SWG-Agent.exe', 'SWG-Agent-Service.exe', 'SWG-Agent-CLI.exe', 'ca.crt', 'SWG-Agent-Common.ps1')) {
      throw "Missing required $src"
    }
    continue
  }
  Copy-Item $src (Join-Path $dir $f) -Force
}

# W6F-INSTALL-R4: appliance.json names the appliance's data gateway (the per-appliance download) and
# Apply-SWG-Lab-Proxy.ps1 ships only in a lab build: one left by an earlier install must not set a
# proxy or a logon task that this package does not carry.
foreach ($f in @('appliance.json', 'Apply-SWG-Lab-Proxy.ps1')) {
  $stale = Join-Path $dir $f
  if (-not (Test-Path -LiteralPath (Join-Path $Source $f)) -and (Test-Path -LiteralPath $stale)) {
    Remove-Item -LiteralPath $stale -Force
  }
}

[Environment]::SetEnvironmentVariable('PILOT_STATE_DIR', $stateDir, 'Machine')
$env:PILOT_STATE_DIR = $stateDir

# The agent pins the appliance from ca.crt + box-public-key.pem in $dir (never from the network).
# A bundle without the key (downloaded before this release) installs, but cannot enrol.
if (-not (Test-Path (Join-Path $dir 'box-public-key.pem'))) {
  Write-Warning 'This bundle has no box-public-key.pem: enrolment will be refused. Download a new bundle from the Admin UI.'
}

$ca = Join-Path $dir 'ca.crt'
$cli = Join-Path $dir 'SWG-Agent-CLI.exe'
$agent = Join-Path $dir 'SWG-Agent.exe'
$svcExe = Join-Path $dir 'SWG-Agent-Service.exe'

certutil -addstore Root $ca | Out-Null
& $cli install-ca --ca $ca --system
$leaf = Join-Path $dir 'codesign-leaf.crt'
if (-not (Test-Path $leaf)) { $leaf = Join-Path $Source 'codesign-leaf.crt' }
if (Test-Path $leaf) {
  certutil -addstore -f TrustedPublisher $leaf | Out-Null
}

$proxy = Set-SWGProxyForUserAndMachine
$proxyScript = Join-Path $dir 'Apply-SWG-Lab-Proxy.ps1'
if (Test-Path (Join-Path $Source 'Apply-SWG-Lab-Proxy.ps1')) {
  Copy-Item (Join-Path $Source 'Apply-SWG-Lab-Proxy.ps1') $proxyScript -Force
}

$runVal = "`"$agent`""
New-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SWG-Agent' -Value $runVal -PropertyType String -Force | Out-Null
Register-SWGTrayLogonTask -AgentExe $agent

$proxyTask = 'SWG Lab Proxy'
Unregister-ScheduledTask -TaskName $proxyTask -Confirm:$false -ErrorAction SilentlyContinue
if (Test-Path $proxyScript) {
  $pa = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$proxyScript`""
  $pt = New-ScheduledTaskTrigger -AtLogOn
  $pp = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
  Register-ScheduledTask -TaskName $proxyTask -Action $pa -Trigger $pt -Principal $pp -Force | Out-Null
}

Install-SWGWindowsService -BinPath $svcExe

# F-117: stamp the install dir once every file is copied and the service is installed (not
# mid-copy). The tray is a per-user UI step that cannot start without a desktop (WinRM,
# Intune, SYSTEM installs), so the downgrade guard must not depend on it.
$verSrc = Join-Path $Source 'SWG-Agent.version'
if (Test-Path -LiteralPath $verSrc) {
  Copy-Item -LiteralPath $verSrc -Destination (Join-Path $dir 'SWG-Agent.version') -Force
}

# W7: Intune, GPO, an RMM tool, WinRM and the MSI run this script as SYSTEM or in session 0, often
# with nobody logged on: no desktop here. Then the tray step never throws (the logon task starts the
# tray in a logged-on user's session, or at the next logon) and the readiness check does not need
# the tray; files, service, pipe and proxy stay required. An interactive install (admin
# double-click, Setup wizard) is unchanged: Start-SWGTrayNow still throws when the tray dies.
$unattended = Get-SWGUnattendedReason
$tray = $null
if ($unattended) {
  Write-Host "Unattended install ($unattended): the tray is started through its logon task, not from here."
  $tray = Start-SWGTrayUnattended -AgentExe $agent
} else {
  Start-SWGTrayNow -AgentExe $agent | Out-Null
}
New-SWGAgentShortcuts -AgentExe $agent

$check = Test-SWGAgentReady -TrayOptional:([bool]$unattended)
Write-SWGAgentReady $check
if (-not $check.Ok) {
  throw 'Install finished but health checks failed. Fix the errors above before enrolling.'
}

# W6F-INSTALL-R3: the install never enrols. On a PC that is not enrolled yet the service runs and
# waits for the enrolment (pipe up; no network call and no proxy, CA or firewall change by the
# service until then). That is the expected state after an install: information, never a readiness
# error (the check above stays as strict: service Running and pipe present).
$enrolled = $false
$stateFile = Join-Path $stateDir 'state.json'
if (Test-Path -LiteralPath $stateFile) {
  $enrolled = [bool](Get-Content -Raw -LiteralPath $stateFile | ConvertFrom-Json).device_id
}
# W6F-INSTALL-R4: the enrolment address is the package's (appliance.json), never a built-in one.
$applianceInfo = Get-SWGApplianceInfo -Dir $dir
$enrolUrl = if ($applianceInfo) { $applianceInfo.EnrollServerUrl } else { 'THE_ENROLMENT_ADDRESS_SHOWN_IN_THE_ADMIN_UI' }

Write-Host ""
Write-Host "SWG Agent installed to $dir" -ForegroundColor Green
if ($proxy) {
  Write-Host "  Proxy written: $proxy (Settings -> Network -> Proxy)" -ForegroundColor Green
} else {
  Write-Host "  No proxy set at install: this package names no appliance gateway. The agent sets it after enrolment." -ForegroundColor Yellow
}
if ($unattended) {
  Write-Host "  Service SWGAgent is Running." -ForegroundColor Green
  Write-Host "  Tray: $($tray.Message)" -ForegroundColor $(if ($tray.Started) { 'Green' } else { 'Yellow' })
} else {
  Write-Host "  Service SWGAgent is Running. Tray should be in the notification area." -ForegroundColor Green
}
Write-Host "  Desktop / Start Menu: Amastan Agent (troubleshooting + software)." -ForegroundColor Green
if (-not $enrolled) {
  Write-Host "  Not enrolled yet - enrol next (below). The service is running and waits for the enrolment." -ForegroundColor Yellow
}
Write-Host ""
Write-Host "Next (elevated, in $dir):" -ForegroundColor Yellow
Write-Host "  Enroll-SWG-Agent.bat YOUR_ENROLLMENT_CODE $enrolUrl"
Write-Host "Or run Setup-SWG-Agent.bat and paste the code on the Finish page."
Write-Host ""
