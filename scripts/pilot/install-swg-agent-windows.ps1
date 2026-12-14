# Install SWG Windows agent on a lab client (run elevated on WinVM01/02).
# Files expected in C:\Program Files\AI-SWG\: SWG-Agent.exe, SWG-Agent-CLI.exe, SWG-Agent.cmd, ca.crt
$ErrorActionPreference = 'Stop'
$dir = 'C:\Program Files\AI-SWG'
$agent = Join-Path $dir 'SWG-Agent.exe'
$launcher = Join-Path $dir 'SWG-Agent.cmd'
$cli = Join-Path $dir 'SWG-Agent-CLI.exe'
$ca = Join-Path $dir 'ca.crt'
$stateDir = 'C:\ProgramData\AI-SWG\pilot'

if (-not (Test-Path $agent)) { throw "Missing $agent" }
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null

# Migrate per-user enrollment to machine-wide state (first profile wins)
if (-not (Test-Path (Join-Path $stateDir 'state.json'))) {
  $existing = Get-ChildItem -Recurse -Filter state.json -ErrorAction SilentlyContinue 'C:\Users' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if ($existing) { Copy-Item $existing.FullName (Join-Path $stateDir 'state.json') -Force }
}

[Environment]::SetEnvironmentVariable('PILOT_STATE_DIR', $stateDir, 'Machine')

if (Test-Path $ca) {
  certutil -addstore Root $ca | Out-Null
  if (Test-Path $cli) {
    $env:PILOT_STATE_DIR = $stateDir
    & $cli install-ca --ca $ca --system 2>&1 | Out-Null
  }
}

Get-Process SWG-Agent,pilot-tray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
if (Test-Path $launcher) { Start-Process $launcher } else { Start-Process $agent }

# Launch .exe directly — .cmd flashes a console window at logon.
# Launch .exe directly — .cmd flashes a console window at logon; no subcommand needed.
$runVal = "`"$agent`""
New-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SWG-Agent' -Value $runVal -PropertyType String -Force | Out-Null

cmd /c "schtasks /Delete /TN `"SWG Agent`" /F >nul 2>&1"
cmd /c "schtasks /Delete /TN `"SWG Agent Tray`" /F >nul 2>&1"
cmd /c "schtasks /Delete /TN `"AI-SWG Pilot Tray`" /F >nul 2>&1"
cmd /c "schtasks /Create /TN `"SWG Agent`" /TR $runVal /SC ONLOGON /RL LIMITED /F"

Write-Output "SWG Agent installed. Tray starts at logon for all users."
if (Test-Path $cli) {
  $env:PILOT_STATE_DIR = $stateDir
  & $cli status
}
