#!/usr/bin/env bash
# Read-only check: service, tray process, Run keys, delayed logon task on WIN11-01.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"
"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" <<'PY'
import sys, winrm
ip, user, pw = sys.argv[1:4]
ps = r"""
$ErrorActionPreference = 'Continue'
$svc = Get-Service SWGAgent -ErrorAction SilentlyContinue
$tray = Get-Process SWG-Agent -ErrorAction SilentlyContinue
$hk = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name SWG-Agent -ErrorAction SilentlyContinue
$task = Get-ScheduledTask -TaskName 'SWG Agent' -ErrorAction SilentlyContinue
$delay = $null
if ($task) { $delay = $task.Triggers[0].Delay }
$startup = Test-Path ([Environment]::GetFolderPath('CommonStartup') + '\Amastan Agent.lnk')
$hkcu = @()
Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
  $own = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
  if (-not $own.User) { return }
  try {
    $sid = (New-Object System.Security.Principal.NTAccount($own.Domain, $own.User)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $run = Get-ItemProperty "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run" -Name SWG-Agent -ErrorAction SilentlyContinue
    $hkcu += ("{0}\{1}={2}" -f $own.Domain, $own.User, $(if ($run) { $run.'SWG-Agent' } else { 'missing' }))
  } catch {}
}
$userTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'SWG Agent Tray*' } | ForEach-Object { $_.TaskName + '=' + $_.State + ' delay=' + $_.Triggers[0].Delay })
$log = 'C:\ProgramData\AI-SWG\pilot\user\tray.log'
$tail = if (Test-Path $log) { Get-Content $log -Tail 8 } else { '(no tray.log)' }
$session = Get-CimInstance Win32_Process -Filter "Name = 'SWG-Agent.exe'" -ErrorAction SilentlyContinue | ForEach-Object { 'pid=' + $_.ProcessId + ' session=' + $_.SessionId }
Write-Output ("SERVICE=" + $(if ($svc) { $svc.Status } else { 'missing' }))
Write-Output ("TRAY=" + $(if ($tray) { 'running pid=' + $tray.Id } else { 'missing' }))
Write-Output ("TRAY_SESSION=" + ($session -join ';'))
Write-Output ("HKLM_RUN=" + $(if ($hk) { $hk.'SWG-Agent' } else { 'missing' }))
Write-Output ("HKCU_RUN=" + $(if ($hkcu) { $hkcu -join '; ' } else { 'none' }))
Write-Output ("TASK=" + $(if ($task) { $task.State } else { 'missing' }))
Write-Output ("TASK_DELAY=" + $delay)
Write-Output ("USER_TASKS=" + $(if ($userTasks) { $userTasks -join '; ' } else { 'none' }))
Write-Output ("STARTUP_LNK=" + $startup)
Write-Output "TRAY_LOG="
$tail
"""
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=60)
r = s.run_ps(ps)
print((r.std_out or b"").decode("utf-8", "replace"))
if r.status_code:
    raise SystemExit(r.status_code)
PY
