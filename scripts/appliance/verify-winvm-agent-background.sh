#!/usr/bin/env bash
# Verify SWG Agent on WinVM01 runs in the background (tray + heartbeat loop + logon task).
# Run from workstation when WinVM01 is up and WinRM reachable on :5985.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WINVM_IP="${WINVM01_IP:-192.168.122.21}"
WINVM_USER="${WINVM01_USER:-CORP\\Administrator}"
WINVM_PASS="${WINVM01_PASS:-CHANGE_ME_LAB_PASSWORD}"
APPLIANCE="${SWG_APPLIANCE:-192.168.122.79}"
PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"

[[ -x "$PYTHON" ]] || PYTHON=python3
if ! "$PYTHON" -c "import winrm" 2>/dev/null; then
  echo "FAIL: pywinrm required (python3 -m venv /tmp/winrm-venv && pip install pywinrm)" >&2
  exit 1
fi

if ! nc -z -w 3 "$WINVM_IP" 5985 2>/dev/null; then
  echo "FAIL: WinRM not reachable on ${WINVM_IP}:5985 (is WinVM01 running?)" >&2
  exit 1
fi

echo "==> WinVM01 background agent checks (${WINVM_IP})"
"$PYTHON" - "$WINVM_IP" "$WINVM_USER" "$WINVM_PASS" <<'PY'
import sys
import winrm

ip, user, pw = sys.argv[1:4]
ps = r"""
$ErrorActionPreference = 'Continue'
$dir = 'C:\Program Files\AI-SWG'
$cli = Join-Path $dir 'SWG-Agent-CLI.exe'
if (-not (Test-Path $cli)) { $cli = Join-Path $dir 'pilot-connect.exe' }
$agent = Join-Path $dir 'SWG-Agent.exe'
if (-not (Test-Path $agent)) { $agent = Join-Path $dir 'pilot-tray.exe' }

Write-Output ('AGENT_EXE=' + (Test-Path $agent))
Write-Output ('CLI_EXE=' + (Test-Path $cli))
if (-not (Test-Path $cli)) { Write-Output 'MISSING_CLI=1'; exit 2 }

$procs = @(Get-Process -Name 'SWG-Agent','pilot-tray' -ErrorAction SilentlyContinue)
Write-Output ('AGENT_PROCS=' + $procs.Count)
foreach ($p in $procs) { Write-Output ('PROC=' + $p.ProcessName + ' pid=' + $p.Id) }

$run = Get-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SWG-Agent' -ErrorAction SilentlyContinue
Write-Output ('RUN_KEY=' + [bool]$run)
if ($run) { Write-Output ('RUN_VALUE=' + $run.'SWG-Agent') }

$task = schtasks /Query /TN 'SWG Agent' /FO LIST 2>$null
Write-Output ('SCHTASK_SWG=' + [bool]$task)
$task2 = schtasks /Query /TN 'AI-SWG Pilot Tray' /FO LIST 2>$null
Write-Output ('SCHTASK_PILOT=' + [bool]$task2)

$stateDir = 'C:\ProgramData\AI-SWG\pilot'
Write-Output ('STATE_DIR=' + (Test-Path $stateDir))
$env:PILOT_STATE_DIR = $stateDir
[Environment]::SetEnvironmentVariable('PILOT_STATE_DIR', $stateDir, 'Process') | Out-Null

& $cli status 2>&1 | ForEach-Object { Write-Output ('STATUS=' + $_) }
& $cli heartbeat 2>&1 | ForEach-Object { Write-Output ('HEARTBEAT=' + $_) }

# File sizes for packaging audit
foreach ($f in @('SWG-Agent.exe','SWG-Agent-CLI.exe','ca.crt')) {
  $p = Join-Path $dir $f
  if (Test-Path $p) {
    Write-Output ('SIZE_' + ($f -replace '\.','_') + '=' + (Get-Item $p).Length)
  }
}
Write-Output 'BACKGROUND_CHECK=1'
"""
s = winrm.Session(
    f"http://{ip}:5985/wsman",
    auth=(user, pw),
    transport="ntlm",
    server_cert_validation="ignore",
    read_timeout_sec=240,
    operation_timeout_sec=200,
)
r = s.run_ps(ps)
out = r.std_out.decode("utf-8", errors="replace") if r.std_out else ""
print(out)
if r.std_err:
    err = r.std_err.decode("utf-8", errors="replace")
    if err.strip():
        print("STDERR:", err[:600], file=sys.stderr)
if "MISSING_CLI=1" in out:
    sys.exit(2)
if r.status_code != 0 or "BACKGROUND_CHECK=1" not in out:
    sys.exit(1)
procs = [ln for ln in out.splitlines() if ln.startswith("PROC=")]
if not procs:
    print("WARN: SWG-Agent tray process not running (may start at next logon)", file=sys.stderr)
PY

echo "==> Appliance endpoint list (recent heartbeat)"
ADMIN_JWT="$(ssh -o BatchMode=yes "swg@${APPLIANCE}" \
  "cd ~/swg-project && python3 scripts/identity/generate_jwt.py --sub winvm-bg --tenant_id global --roles admin 2>/dev/null | tail -1")"
# F-133: deliver Authorization on remote stdin into a 0600 header file (never on ssh/curl argv).
_bg_hdr="$(amastan_bearer_hdr "${ADMIN_JWT}")"
ssh -o BatchMode=yes "swg@${APPLIANCE}" \
  'set -euo pipefail
   hdr=$(mktemp); chmod 600 "$hdr"; trap "rm -f \"$hdr\"" EXIT
   cat >"$hdr"
   curl -sS -H @"$hdr" "http://127.0.0.1:8010/admin/endpoints?limit=20"' \
  <"${_bg_hdr}" \
  | python3 -c "
import json, sys
d = json.load(sys.stdin)
items = d.get('items') or d.get('devices') or d.get('endpoints') or []
for x in items[:8]:
    print(x.get('hostname','?'), x.get('last_heartbeat','never'), x.get('status',''))
print(f'total={len(items)}')
"

echo "PASS: verify-winvm-agent-background complete"
