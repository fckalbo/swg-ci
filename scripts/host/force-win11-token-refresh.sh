#!/usr/bin/env bash
# Force WIN11-01 to POST /pilot/refresh once. Do not re-enroll.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"
if [[ ! -x "$PYTHON" ]] || ! "$PYTHON" -c "import winrm" 2>/dev/null; then
  python3 -m venv /tmp/winrm-venv
  /tmp/winrm-venv/bin/pip install -q pywinrm
  PYTHON=/tmp/winrm-venv/bin/python
fi

"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" <<'PY'
import sys, time, winrm
ip, user, pw = sys.argv[1:4]
ps = r"""
$ErrorActionPreference = 'Stop'
$svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\SWGAgent'
New-ItemProperty -Path $svcKey -Name Environment -PropertyType MultiString -Value @('PILOT_FORCE_TOKEN_REFRESH=1') -Force | Out-Null
Restart-Service SWGAgent -Force
Start-Sleep -Seconds 20
Remove-ItemProperty -Path $svcKey -Name Environment -ErrorAction SilentlyContinue
Restart-Service SWGAgent -Force
Start-Sleep -Seconds 8
Write-Output 'FORCE_REFRESH_DONE'
$stPath = 'C:\ProgramData\AI-SWG\pilot\state.json'
if (Test-Path $stPath) {
  $js = Get-Content $stPath -Raw | ConvertFrom-Json
  Write-Output ('DEVICE_ID=' + $js.device_id)
  Write-Output ('SERVER=' + $js.server)
}
"""
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=120, operation_timeout_sec=90)
r = s.run_ps(ps)
out = (r.std_out or b"").decode("utf-8", "replace")
err = (r.std_err or b"").decode("utf-8", "replace")
print(out)
if err.strip():
    print(err[:2000], file=sys.stderr)
if r.status_code:
    raise SystemExit(r.status_code)
if "FORCE_REFRESH_DONE" not in out:
    raise SystemExit("force refresh did not finish")
PY
echo OK
