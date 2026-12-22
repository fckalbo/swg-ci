#!/usr/bin/env bash
# Uninstall + install the current Windows agent on WIN11-01, then start the
# tray in the logged-on console session so the icon can appear.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"

PYTHON="${WINRM_PYTHON:-}"
if [[ -z "$PYTHON" ]]; then
  if [[ -x /tmp/winrm-venv/bin/python ]] && /tmp/winrm-venv/bin/python -c "import winrm" 2>/dev/null; then
    PYTHON=/tmp/winrm-venv/bin/python
  else
    python3 -m venv /tmp/winrm-venv
    /tmp/winrm-venv/bin/pip install -q pywinrm
    PYTHON=/tmp/winrm-venv/bin/python
  fi
fi

echo "==> sidecar health"
curl -sf --max-time 5 "http://${SWG_DATA_IP}:8010/health" >/dev/null

echo "==> mint enroll code"
CODE_JSON="$(ssh -o BatchMode=yes "swg@${SWG_MGMT_IP}" \
  /home/swg/swg-project/scripts/appliance/mint-lab-enroll-code.sh)"
ENROLL_CODE="$(python3 -c "
import json, re, sys
t = sys.argv[1]
m = re.search(r'\{.*\}', t, re.S)
obj = json.loads(m.group(0) if m else t)
print(obj['code'])
" "$CODE_JSON")"
[[ -n "$ENROLL_CODE" ]] || { echo "FAIL: no enroll code" >&2; exit 1; }
echo "FACT enroll code minted"

SERVE="$ROOT/dist/SWG-Agent-Windows"
cp -f "$ROOT/scripts/pilot/Reinstall-SWG-Agent-Live.ps1" "$SERVE/Reinstall-SWG-Agent-Live.ps1"
[[ -f "$SERVE/SWG-Agent.exe" && -f "$SERVE/SWG-Agent-Service.exe" && -f "$SERVE/Reinstall-SWG-Agent-Live.ps1" ]] \
  || { echo "FAIL: package incomplete in $SERVE" >&2; exit 1; }

if pgrep -f 'http.server 8765' >/dev/null 2>&1; then
  pkill -f 'http.server 8765' || true
  sleep 1
fi
( cd "$SERVE" && python3 -m http.server 8765 --bind 0.0.0.0 ) >/tmp/amastan-agent-http.log 2>&1 &
HTTP_PID=$!
sleep 1
curl -sf --max-time 3 "http://192.168.122.1:8765/Reinstall-SWG-Agent-Live.ps1" >/dev/null \
  || { echo "FAIL: http.server 8765" >&2; kill "$HTTP_PID" 2>/dev/null || true; exit 1; }

run_winrm() {
  local user="$1"
  echo "==> WinRM as ${user} on ${WIN_IP}"
  "$PYTHON" - "$WIN_IP" "$user" "$WINVM01_PASS" "$ENROLL_CODE" "$PILOT_SERVER" <<'PY'
import sys
import winrm

ip, user, pw, code, server = sys.argv[1:6]
ps = (
    "$ErrorActionPreference='Stop';"
    "$d='C:\\Windows\\Temp\\SWG-Agent-Windows'; New-Item -ItemType Directory -Force -Path $d | Out-Null;"
    "Invoke-WebRequest -Uri 'http://192.168.122.1:8765/Reinstall-SWG-Agent-Live.ps1' "
    "-OutFile (Join-Path $d 'Reinstall-SWG-Agent-Live.ps1') -UseBasicParsing;"
    # P3 ENROL-CODE-PS-EVENTLOG: Reinstall takes the code only from SWG_ENROLL_CODE. The WinRM script
    # text (powershell -encodedcommand) still carries it: lab-only residual.
    f"$env:SWG_ENROLL_CODE='{code}'; powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $d 'Reinstall-SWG-Agent-Live.ps1') -Server '{server}'"
)
s = winrm.Session(
    f"http://{ip}:5985/wsman",
    auth=(user, pw),
    transport="ntlm",
    server_cert_validation="ignore",
    read_timeout_sec=420,
    operation_timeout_sec=400,
)
r = s.run_ps(ps)
out = (r.std_out or b"").decode("utf-8", "replace")
err = (r.std_err or b"").decode("utf-8", "replace")
print(out)
if err.strip():
    print(err[:2500], file=sys.stderr)
if r.status_code:
    raise SystemExit(r.status_code)
if "INSTALL_DONE" not in out:
    raise SystemExit("install did not finish")
PY
}

set +e
run_winrm "${WINVM01_USER}"
rc=$?
kill "$HTTP_PID" 2>/dev/null || true
exit "$rc"
