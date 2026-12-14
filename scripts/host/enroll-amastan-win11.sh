#!/usr/bin/env bash
# Enroll WIN11-01 to data-plane sidecar :8010 and set PAC .79:80.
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

echo "==> sidecar health on data IP"
curl -sf --max-time 5 "http://${SWG_DATA_IP}:8010/health" >/dev/null
code="$(curl -sS -o /tmp/pilot-status.out -w '%{http_code}' --max-time 5 "http://${SWG_DATA_IP}:8010/pilot/status" || true)"
echo "FACT /pilot/status HTTP ${code} (expect 401 without token)"

echo "==> refresh agent zip on appliance"
ssh -o BatchMode=yes "swg@${SWG_MGMT_IP}" \
  /home/swg/swg-project/scripts/appliance/ensure-windows-agent-package.sh

echo "==> mint enroll code on appliance"
CODE="$(ssh -o BatchMode=yes "swg@${SWG_MGMT_IP}" \
  /home/swg/swg-project/scripts/appliance/mint-lab-enroll-code.sh)"
ENROLL_CODE="$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['code'])" "$CODE")"
[[ -n "$ENROLL_CODE" ]] || { echo "FAIL: no enroll code from ${CODE:-empty}" >&2; exit 1; }

echo "==> serve package from hypervisor"
pkill -f 'http.server 8765' 2>/dev/null || true
STAGE="$(mktemp -d)"
# Prefer appliance zip via scp
scp -O -q "swg@${SWG_MGMT_IP}:~/swg-project/dist/SWG-Agent-Windows.zip" "$STAGE/SWG-Agent-Windows.zip" || true
if [[ -s "$STAGE/SWG-Agent-Windows.zip" ]]; then
  python3 - "$STAGE" <<'PY'
import zipfile, pathlib, sys
z = pathlib.Path(sys.argv[1]) / "SWG-Agent-Windows.zip"
out = pathlib.Path(sys.argv[1]) / "pkg"
out.mkdir(exist_ok=True)
zipfile.ZipFile(z).extractall(out)
PY
  SERVE="$STAGE/pkg"
else
  SERVE="$ROOT/dist/SWG-Agent-Windows"
fi
( cd "$SERVE" && python3 -m http.server 8765 --bind 0.0.0.0 ) >/tmp/amastan-agent-http.log 2>&1 &
HTTP_PID=$!
sleep 1

"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" "$ENROLL_CODE" "$PILOT_SERVER" "$SWG_DATA_IP" <<'PY'
import sys, winrm
ip, user, pw, code, server, data = sys.argv[1:7]
ps = f"""
$ErrorActionPreference = 'Stop'
$dir = 'C:\\Program Files\\AI-SWG'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$base = 'http://192.168.122.1:8765'
foreach ($f in @('SWG-Agent.exe','SWG-Agent-CLI.exe','Install-SWG-Agent.bat','ca.crt','Enroll-SWG-Agent.bat')) {{
  try {{ Invoke-WebRequest -Uri ($base + '/' + $f) -OutFile (Join-Path $dir $f) -UseBasicParsing }} catch {{ }}
}}
$cli = Join-Path $dir 'SWG-Agent-CLI.exe'
if (-not (Test-Path $cli)) {{ throw 'SWG-Agent-CLI.exe missing' }}
& $cli enroll --code {code} --server {server}
& certutil -addstore Root (Join-Path $dir 'ca.crt') | Out-Null
& $cli install-ca --ca (Join-Path $dir 'ca.crt') --system
& $cli heartbeat
$proxy = '{data}:80'
$baseKey = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
Set-ItemProperty -Path $baseKey -Name ProxyEnable -Value 1 -Type DWord
Set-ItemProperty -Path $baseKey -Name ProxyServer -Value $proxy -Type String
Set-ItemProperty -Path $baseKey -Name ProxyOverride -Value '<local>;localhost;127.*;192.168.122.*;*.corp.amastan.local' -Type String
Write-Output 'ENROLL_DONE'
"""
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=300, operation_timeout_sec=280)
r = s.run_ps(ps)
print((r.std_out or b"").decode("utf-8", "replace"))
if r.status_code:
    print((r.std_err or b"").decode("utf-8", "replace")[:2000], file=sys.stderr)
    raise SystemExit(r.status_code)
PY

kill "$HTTP_PID" 2>/dev/null || true
rm -rf "$STAGE"
echo "enroll-amastan-win11: done"
