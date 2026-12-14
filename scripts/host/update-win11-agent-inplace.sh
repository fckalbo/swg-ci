#!/usr/bin/env bash
# Copy the current package onto WIN11-01 and replace binaries without re-enroll.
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

SERVE="$ROOT/dist/SWG-Agent-Windows"
cp -f "$ROOT/scripts/pilot/Update-SWG-Agent-InPlace.ps1" "$SERVE/Update-SWG-Agent-InPlace.ps1"
[[ -f "$SERVE/SWG-Agent.exe" && -f "$SERVE/SWG-Agent-Service.exe" ]] \
  || { echo "FAIL: package incomplete in $SERVE" >&2; exit 1; }

if pgrep -f 'http.server 8765' >/dev/null 2>&1; then
  pkill -f 'http.server 8765' || true
  sleep 1
fi
( cd "$SERVE" && python3 -m http.server 8765 --bind 0.0.0.0 ) >/tmp/amastan-agent-http.log 2>&1 &
HTTP_PID=$!
sleep 1
curl -sf --max-time 3 "http://192.168.122.1:8765/Update-SWG-Agent-InPlace.ps1" >/dev/null \
  || { echo "FAIL: http.server 8765" >&2; kill "$HTTP_PID" 2>/dev/null || true; exit 1; }

"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" <<'PY'
import sys, winrm
ip, user, pw = sys.argv[1:4]
ps = (
    "$ErrorActionPreference='Stop';"
    "$d='C:\\Windows\\Temp\\SWG-Agent-Windows'; New-Item -ItemType Directory -Force -Path $d | Out-Null;"
    "Invoke-WebRequest -Uri 'http://192.168.122.1:8765/Update-SWG-Agent-InPlace.ps1' "
    "-OutFile (Join-Path $d 'Update-SWG-Agent-InPlace.ps1') -UseBasicParsing;"
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $d 'Update-SWG-Agent-InPlace.ps1')"
)
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=180, operation_timeout_sec=160)
r = s.run_ps(ps)
out = (r.std_out or b"").decode("utf-8", "replace")
err = (r.std_err or b"").decode("utf-8", "replace")
print(out)
if err.strip():
    print(err[:2500], file=sys.stderr)
if r.status_code:
    raise SystemExit(r.status_code)
if "UPDATE_DONE" not in out:
    raise SystemExit("update did not finish")
PY
kill "$HTTP_PID" 2>/dev/null || true
echo OK
