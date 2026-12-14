#!/usr/bin/env bash
# Mint a lab enrollment code and run SWG-Agent-CLI enroll on WIN11-01.
# Use when ProgramData state.json has device_id but no token. Does not reinstall.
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

echo "==> mint enroll code"
CODE_JSON="$(ssh -o BatchMode=yes "swg@${SWG_MGMT_IP}" \
  /home/swg/swg-project/scripts/appliance/mint-lab-enroll-code.sh)"
ENROLL_CODE="$(python3 -c "
import json, re, sys
t = sys.argv[1]
m = re.search(r'\{.*\}', t, re.S)
obj = json.loads(m.group(0) if m else t)
print(obj.get('code') or '')
" "$CODE_JSON")"
[[ -n "${ENROLL_CODE}" ]] || { echo "FAIL: no enroll code: ${CODE_JSON}" >&2; exit 1; }
echo "FACT enroll_code_minted=yes"

"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" "$ENROLL_CODE" "$PILOT_SERVER" <<'PY'
import sys, winrm
ip, user, pw, code, server = sys.argv[1:6]
ps = (
    "$ErrorActionPreference='Stop';"
    "$env:PILOT_STATE_DIR='C:\\ProgramData\\AI-SWG\\pilot';"
    "$cli='C:\\Program Files\\AI-SWG\\SWG-Agent-CLI.exe';"
    f"Write-Output ('ENROLL_START server={server}');"
    f"& $cli enroll --code '{code}' --server '{server}';"
    "Write-Output ('ENROLL_EXIT=' + $LASTEXITCODE);"
    "Restart-Service SWGAgent -Force;"
    "Start-Sleep -Seconds 3;"
    "& $cli heartbeat; Write-Output ('HB_EXIT=' + $LASTEXITCODE);"
    "& $cli status;"
    "$raw = Get-Content 'C:\\ProgramData\\AI-SWG\\pilot\\state.json' -Raw;"
    "$j = $raw | ConvertFrom-Json;"
    "Write-Output ('AFTER_DEVICE_ID=' + $j.device_id);"
    "Write-Output ('AFTER_HAS_PLAIN=' + [bool]$j.device_token);"
    "Write-Output ('AFTER_HAS_ENC=' + [bool]$j.device_token_enc);"
    "Write-Output ('ENROLL_CLI_DONE');"
)
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=180, operation_timeout_sec=150)
r = s.run_ps(ps)
print((r.std_out or b"").decode("utf-8", "replace"))
err = (r.std_err or b"").decode("utf-8", "replace")
if err.strip():
    print(err[:3000], file=sys.stderr)
if r.status_code:
    raise SystemExit(r.status_code)
if "ENROLL_CLI_DONE" not in (r.std_out or b"").decode("utf-8", "replace"):
    raise SystemExit("enroll did not finish")
PY
