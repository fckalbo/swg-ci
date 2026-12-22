# Enroll SWG Agent after Install-SWG-Agent.ps1 (run as Administrator).
# Server: the appliance's data-plane enrolment address, http://<data address>:8010 as the Admin UI
# shows it - never the management address or the Admin UI (:8080).
# P3 ENROL-CODE-PS-EVENTLOG: the enrolment code comes in this process's environment, SWG_ENROLL_CODE
# (Enroll-SWG-Agent.bat CODE SERVER, the MSI SwgEnroll action, the Setup wizard), never on a command
# line: the "Windows PowerShell" event log (400/403/600 HostApplication) records powershell.exe's
# command line and every user of the PC can read it. -Code is kept only to refuse it.
param(
  [string]$Code,
  [Parameter(Mandatory = $true)]
  [string]$Server,
  [switch]$CheckServer
)

$ErrorActionPreference = 'Stop'
if ($PSBoundParameters.ContainsKey('Code')) {
  throw '-Code is refused and nothing was sent: a code on the PowerShell command line is written to the Windows PowerShell event log, which every user of this PC can read. Revoke that code in the Admin UI, then enrol with a new one: Enroll-SWG-Agent.bat CODE SERVER.'
}
# Read once and removed from this process at once; set again only around the CLI enrolment below.
$enrolCode = $env:SWG_ENROLL_CODE
Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue
if (-not $enrolCode -and -not $CheckServer) {
  throw 'No enrolment code: run Enroll-SWG-Agent.bat CODE SERVER as Administrator.'
}
if ($Server -match ':8080') {
  throw "Server must be the appliance's data-plane enrolment address (http://<data address>:8010, shown in the Admin UI), not the Admin UI (:8080)."
}

# W6F-INSTALL-R3: the management address is refused by what the appliance answers, never by an
# address written here. Only the data-plane enrolment listener answers GET /health with the
# appliance's health JSON; the management address has no such listener (closed there, or the
# Admin UI). Asked directly (no proxy, no redirect, 5 s), before the proxy is written and before
# the code is sent: on any other answer nothing is sent and the enrolment stops here.
function Get-SWGEnrolListenerProblem {
  param([Parameter(Mandatory = $true)][string]$Url, [int]$TimeoutMs = 5000)
  $base = $null
  # W6F-INSTALL-R5: enrolment is plain http on the data address, port 8010 (frozen baseline; the
  # TLS control plane :8443 comes after the enrolment).
  if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$base) -or $base.Scheme -ne 'http') {
    return 'it is not an http:// address (enrolment is http://<data address>:8010)'
  }
  if ($base.Port -ne 8010) {
    return 'it is not port 8010 (enrolment is http://<data address>:8010)'
  }
  if ($base.AbsolutePath -ne '/' -or $base.Query -or $base.Fragment) {
    return 'it has a path; give only http://<data address>:8010'
  }
  $req = [System.Net.HttpWebRequest]::Create((New-Object System.Uri($base, '/health')))
  $req.Method = 'GET'
  $req.Proxy = $null
  $req.AllowAutoRedirect = $false
  $req.Timeout = $TimeoutMs
  $req.ReadWriteTimeout = $TimeoutMs
  try {
    $resp = $req.GetResponse()
  } catch {
    $e = $_.Exception
    while ($e -and -not ($e -is [System.Net.WebException])) { $e = $e.InnerException }
    if ($e -and $e.Response) {
      $code = [int]$e.Response.StatusCode
      $e.Response.Close()
      return "it answered HTTP $code to GET /health"
    }
    return "no answer to GET /health ($($_.Exception.Message))"
  }
  try {
    $code = [int]$resp.StatusCode
    $body = (New-Object System.IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
  } finally {
    $resp.Close()
  }
  if ($code -ne 200) {
    return "it answered HTTP $code to GET /health"
  }
  try {
    $health = $body | ConvertFrom-Json
  } catch {
    return 'its GET /health answer is not the appliance health JSON'
  }
  if ("$($health.status)" -ne 'ok') {
    return 'its GET /health answer is not the appliance health JSON'
  }
  return $null
}

$listenerProblem = Get-SWGEnrolListenerProblem -Url $Server
if ($listenerProblem) {
  throw "Server $Server is not the appliance's data-plane enrolment listener: $listenerProblem. Nothing was sent. Use the enrolment address shown in the Admin UI (http://<data address>:8010), never the management address."
}

# B2-FAILED-MSI-REPLACES-AGENT-BINARIES (W6F run 5b): the MSI runs this script with -CheckServer
# (SwgPrecheck) before SwgInstall changes anything, so a wrong SERVER fails the install with the agent
# already on the PC untouched. Only the checks above run: no code, no agent files, nothing written.
if ($CheckServer) {
  Write-Host "Server $Server answers as the appliance's data-plane enrolment listener. Nothing was sent."
  exit 0
}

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

$env:PILOT_STATE_DIR = $stateDir
[Environment]::SetEnvironmentVariable('PILOT_STATE_DIR', $stateDir, 'Machine')

Set-SWGProxyForUserAndMachine | Out-Null

# The CLI reads SWG_ENROLL_CODE and unsets it; it is set for that one child, never put on its line.
$env:SWG_ENROLL_CODE = $enrolCode
try {
  & $cli enroll --server $Server
} finally {
  Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue
  $enrolCode = $null
}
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

# W7: the MSI (SwgEnroll), Intune and RMM tools run this as SYSTEM or in session 0, often with
# nobody logged on: no desktop here. Then the tray step never throws (the logon task starts the
# tray in a logged-on user's session, or at the next logon) and the readiness check does not need
# the tray. Everything above (admin, server, enrol, service) and the enrolled check stay as strict
# as before. An interactive enrolment (admin, Setup wizard) is unchanged.
$unattended = Get-SWGUnattendedReason
$tray = $null
if (-not (Get-Process -Name SWG-Agent -ErrorAction SilentlyContinue)) {
  if ($unattended) {
    $tray = Start-SWGTrayUnattended -AgentExe $agent
  } else {
    Start-SWGTrayNow -AgentExe $agent | Out-Null
  }
}

& $cli heartbeat
& $cli status

$check = Test-SWGAgentReady -RequireEnroll -TrayOptional:([bool]$unattended)
Write-SWGAgentReady $check
if (-not $check.Ok) {
  throw 'Enroll finished but health checks failed.'
}

Write-Host "Enrolled against $Server" -ForegroundColor Green
if ($tray) {
  Write-Host "Tray: $($tray.Message)" -ForegroundColor $(if ($tray.Started) { 'Green' } else { 'Yellow' })
}
Write-Host "Use the Amastan tray -> Software, or the Amastan Agent desktop app, to install browsers." -ForegroundColor Green
