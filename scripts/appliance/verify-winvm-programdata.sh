#!/usr/bin/env bash
# SWG-ID-07: agent state lives only under C:\ProgramData\AI-SWG\pilot (no local policy cache).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WINVM_IP="${WINVM01_IP:-192.168.122.21}"
WINVM_USER="${WINVM01_USER:-CORP\\Administrator}"
WINVM_PASS="${WINVM01_PASS:-CHANGE_ME_LAB_PASSWORD}"
PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"

if ! ping -c 1 -W 2 "$WINVM_IP" >/dev/null 2>&1; then
  # ICMP often blocked on WinVM; fall through to WinRM probe.
  :
fi
[[ -x "$PYTHON" ]] || PYTHON=python3
if ! "$PYTHON" -c "import winrm" 2>/dev/null; then
  echo "FAIL: pywinrm required" >&2
  exit 1
fi

"$PYTHON" - "$WINVM_IP" "$WINVM_USER" "$WINVM_PASS" <<'PY'
import sys
import winrm

ip, user, pw = sys.argv[1:4]
ps = r"""
$ErrorActionPreference = 'Stop'
$pilotRoot = 'C:\ProgramData\AI-SWG\pilot'
$bad = @()
if (-not (Test-Path $pilotRoot)) {
  Write-Output 'MISSING_PILOT_ROOT=1'
  exit 2
}
$state = Join-Path $pilotRoot 'state.json'
if (-not (Test-Path $state)) {
  Write-Output 'WARN_NO_STATE=1'
}
# Policy cache must not live outside ProgramData pilot tree.
$suspect = @(
  'C:\ProgramData\AI-SWG\policy',
  'C:\ProgramData\AI-SWG\cache',
  "$env:LOCALAPPDATA\AI-SWG\policy",
  "$env:APPDATA\AI-SWG\policy",
  'C:\Program Files\AI-SWG\policy.json',
  'C:\Program Files\AI-SWG\policy'
)
foreach ($p in $suspect) {
  if (Test-Path $p) { $bad += $p }
}
if ($bad.Count -gt 0) {
  Write-Output ('POLICY_CACHE_OUTSIDE=' + ($bad -join ';'))
  exit 1
}
$files = @(Get-ChildItem -Path $pilotRoot -Recurse -File -ErrorAction SilentlyContinue)
Write-Output ('PROGRAMDATA_FILES=' + $files.Count)
Write-Output ('PROGRAMDATA_ROOT=' + $pilotRoot)
Write-Output 'PROGRAMDATA_OK=1'
"""
s = winrm.Session(
    f"http://{ip}:5985/wsman",
    auth=(user, pw),
    transport="ntlm",
    server_cert_validation="ignore",
    read_timeout_sec=120,
    operation_timeout_sec=90,
)
r = s.run_ps(ps)
out = r.std_out.decode("utf-8", errors="replace") if r.std_out else ""
print(out.strip())
if "MISSING_PILOT_ROOT=1" in out:
    print("SKIP: pilot ProgramData dir missing (agent not enrolled)", file=sys.stderr)
    sys.exit(2)
if r.status_code != 0 or "PROGRAMDATA_OK=1" not in out:
    err = r.std_err.decode("utf-8", errors="replace") if r.std_err else ""
    print(err[:400], file=sys.stderr)
    sys.exit(1)
PY

echo "PASS: SWG-ID-07 ProgramData-only agent state"
