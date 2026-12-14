#!/usr/bin/env bash
# Live WIN11-01 user-path: HTTPS via WinINET system proxy .79:80 (not :8088).
# Records MITM leaf issuer vs live Pilot CA. Does not re-enroll or import NSS.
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

LAB_TS="${LAB_TS:-$(date -u +%Y%m%dH%M%S)}"
BLOCK_DOMAIN="${BLOCK_DOMAIN:-}"
WANT_SHA256="${WANT_SHA256:-CA:E7:C6:10:17:1A:86:01:6F:CB:8F:0F:36:AA:11:D9:CA:F6:2E:4D:13:E8:3B:25:A8:0F:2D:C5:30:59:78:4C}"
PROXY_HOST="${SWG_PROXY_HOST:-192.168.122.79}"
PROXY_PORT="${SWG_PROXY_PORT:-80}"
if [[ "${PROXY_PORT}" == "8088" ]]; then
  echo "FAIL: refusing default :8088; this probe uses data-plane :80" >&2
  exit 2
fi

PORT="${USERPATH_HTTP_PORT:-8769}"
SERVE="$ROOT/scripts/host"
if pgrep -f "http.server ${PORT}" >/dev/null 2>&1; then
  pkill -f "http.server ${PORT}" || true
  sleep 1
fi
( cd "$SERVE" && python3 -m http.server "$PORT" --bind 0.0.0.0 ) >/tmp/amastan-userpath-http.log 2>&1 &
HTTP_PID=$!
cleanup() { kill "$HTTP_PID" 2>/dev/null || true; }
trap cleanup EXIT
sleep 1
curl -sf --max-time 3 "http://192.168.122.1:${PORT}/probe-win11-user-path.ps1" >/dev/null \
  || { echo "FAIL: http.server ${PORT}" >&2; exit 1; }

echo "FACT hypervisor_lab_ts=${LAB_TS} block=${BLOCK_DOMAIN} proxy=${PROXY_HOST}:${PROXY_PORT}"

"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" "$PORT" "$LAB_TS" "$BLOCK_DOMAIN" "$WANT_SHA256" "$PROXY_HOST" "$PROXY_PORT" <<'PY'
import sys, winrm
ip, user, pw, port, lab_ts, block, want, phost, pport = sys.argv[1:10]
ps = (
    "$ErrorActionPreference='Stop';"
    "$d='C:\\Windows\\Temp\\SWG-Agent-Windows'; New-Item -ItemType Directory -Force -Path $d | Out-Null;"
    f"Invoke-WebRequest -Uri 'http://192.168.122.1:{port}/probe-win11-user-path.ps1' "
    "-OutFile (Join-Path $d 'probe-win11-user-path.ps1') -UseBasicParsing;"
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $d 'probe-win11-user-path.ps1') "
    f"-LabTs '{lab_ts}' -BlockDomain '{block}' -WantSha256 '{want}' "
    f"-ProxyHost '{phost}' -ProxyPort {pport}"
)
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=240, operation_timeout_sec=200)
r = s.run_ps(ps)
out = (r.std_out or b"").decode("utf-8", "replace")
err = (r.std_err or b"").decode("utf-8", "replace")
print(out)
if err.strip():
    print(err[:4000], file=sys.stderr)
if r.status_code:
    raise SystemExit(r.status_code)
if "USER_PATH_DONE" not in out:
    raise SystemExit("user-path probe did not finish")
PY
