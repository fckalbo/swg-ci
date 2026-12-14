#!/usr/bin/env bash
# Dump WIN11-01 troubleshooting-tile inputs (state.json enc vs plaintext, proxy).
# Does not re-enroll. Does not Confirm a CA.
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

PORT="${TSHOOT_DEBUG_HTTP_PORT:-8772}"
SERVE="$ROOT/scripts/host"
if pgrep -f "http.server ${PORT}" >/dev/null 2>&1; then
  pkill -f "http.server ${PORT}" || true
  sleep 1
fi
( cd "$SERVE" && python3 -m http.server "$PORT" --bind 0.0.0.0 ) >/tmp/amastan-tshoot-debug-http.log 2>&1 &
HTTP_PID=$!
cleanup() { kill "$HTTP_PID" 2>/dev/null || true; }
trap cleanup EXIT
sleep 1
curl -sf --max-time 3 "http://192.168.122.1:${PORT}/debug-win11-agent-troubleshoot.ps1" >/dev/null \
  || { echo "FAIL: http.server ${PORT}" >&2; exit 1; }

"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" "$PORT" <<'PY'
import sys, winrm
ip, user, pw, port = sys.argv[1:5]
ps = (
    "$ErrorActionPreference='Stop';"
    "$d='C:\\Windows\\Temp\\SWG-Agent-Windows'; New-Item -ItemType Directory -Force -Path $d | Out-Null;"
    f"Invoke-WebRequest -Uri 'http://192.168.122.1:{port}/debug-win11-agent-troubleshoot.ps1' "
    "-OutFile (Join-Path $d 'debug-win11-agent-troubleshoot.ps1') -UseBasicParsing;"
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $d 'debug-win11-agent-troubleshoot.ps1')"
)
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=120, operation_timeout_sec=100)
r = s.run_ps(ps)
out = (r.std_out or b"").decode("utf-8", "replace")
err = (r.std_err or b"").decode("utf-8", "replace")
print(out)
if err.strip():
    print(err[:2500], file=sys.stderr)
if r.status_code:
    raise SystemExit(r.status_code)
if "DEBUG_TSHOOT_DONE" not in out:
    raise SystemExit("tshoot debug did not finish")
PY
