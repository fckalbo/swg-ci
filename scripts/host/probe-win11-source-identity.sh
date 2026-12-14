#!/usr/bin/env bash
# WIN11-01: fetch a lab qa-block-*.test URL through data-plane .79:80 (not :8088).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
URL="${1:?usage: $0 http://qa-block-<ts>.test/}"
case "${URL}" in
  http://qa-block-*.test|http://qa-block-*.test/) ;;
  *)
    echo "FAIL: refusing non lab qa-block URL: ${URL}" >&2
    exit 2
    ;;
esac
PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"
if [[ ! -x "$PYTHON" ]] || ! "$PYTHON" -c "import winrm" 2>/dev/null; then
  python3 -m venv /tmp/winrm-venv
  /tmp/winrm-venv/bin/pip install -q pywinrm
  PYTHON=/tmp/winrm-venv/bin/python
fi
PROXY="${SWG_PROXY_HOST:-192.168.122.79}:${SWG_PROXY_PORT:-80}"
"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" "$URL" "$PROXY" <<'PY'
import sys, winrm
ip, user, pw, url, proxy = sys.argv[1:6]
ps = (
    "$ErrorActionPreference='Continue';"
    f"$url='{url}'; $proxy='http://{proxy}';"
    "$out=Join-Path $env:TEMP 'swg-source-id-body.txt';"
    "$code = curl.exe -sS -o $out -w '%{http_code}' --max-time 25 -x $proxy $url;"
    "'FACT win11_curl_http=' + $code;"
    "if (Test-Path $out) { 'FACT win11_curl_head=' + ((Get-Content $out -TotalCount 3) -join ' | ') }"
)
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=60, operation_timeout_sec=50)
r = s.run_ps(ps)
print((r.std_out or b"").decode("utf-8", "replace"))
err = (r.std_err or b"").decode("utf-8", "replace")
if err.strip():
    print(err[:1500], file=sys.stderr)
raise SystemExit(r.status_code or 0)
PY
