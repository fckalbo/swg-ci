# Enroll SWG Agent after Install-SWG-Agent.ps1 (run as Administrator).
# Lab data plane: http://192.168.122.79:8010 — never .78 or Admin UI :8080.
param(
  [Parameter(Mandatory = $true)]
  [string]$Code,
  [Parameter(Mandatory = $true)]
  [string]$Server
)

$ErrorActionPreference = 'Stop'
$dir = 'C:\Program Files\AI-SWG'
. (Join-Path $dir 'SWG-Agent-Common.ps1')
if (-not (Get-Command Test-SWGAdmin -ErrorAction SilentlyContinue)) {
  . (Join-Path $PSScriptRoot 'SWG-Agent-Common.ps1')
}

if (-not (Test-SWGAdmin)) {
  throw 'Run Enroll-SWG-Agent.bat as Administrator.'
}

$cli = Join-Path (Get-SWGInstallDir) 'SWG-Agent-CLI.exe'
$stateDir = Get-SWGStateDir
$agent = Join-Path (Get-SWGInstallDir) 'SWG-Agent.exe'
$svcExe = Join-Path (Get-SWGInstallDir) 'SWG-Agent-Service.exe'

if (-not (Test-Path $cli)) {
  throw "Run Install-SWG-Agent.bat first. Missing $cli"
}

if ($Server -match ':8080' -or $Server -match '192\.168\.122\.78') {
  throw "Server must be the data-plane sidecar (lab: http://192.168.122.79:8010). Not Admin UI and not .78."
}

$env:PILOT_STATE_DIR = $stateDir
[Environment]::SetEnvironmentVariable('PILOT_STATE_DIR', $stateDir, 'Machine')

Set-SWGProxyForUserAndMachine | Out-Null

& $cli enroll --code $Code --server $Server
if ($LASTEXITCODE -ne 0) {
  throw "enroll failed (exit $LASTEXITCODE)"
}

$svc = Get-Service -Name 'SWGAgent' -ErrorAction SilentlyContinue
if (-not $svc) {
  Install-SWGWindowsService -BinPath $svcExe
} elseif ($svc.Status -ne 'Running') {
  Start-Service -Name 'SWGAgent'
} else {
  Restart-Service -Name 'SWGAgent' -Force
}

if (-not (Get-Process -Name SWG-Agent -ErrorAction SilentlyContinue)) {
  Start-SWGTrayNow -AgentExe $agent | Out-Null
}

& $cli heartbeat
& $cli status

$check = Test-SWGAgentReady -RequireEnroll
Write-SWGAgentReady $check
if (-not $check.Ok) {
  throw 'Enroll finished but health checks failed.'
}

Write-Host "Enrolled against $Server" -ForegroundColor Green
Write-Host "Use the Amastan tray -> Software, or the Amastan Agent desktop app, to install browsers." -ForegroundColor Green
