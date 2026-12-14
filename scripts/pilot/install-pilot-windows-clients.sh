#!/usr/bin/env bash
# Install SWG Agent + enroll on WinVM01/WinVM02 via WinRM.
# Prereqs: SSH mgmt 192.168.122.78, control plane http://192.168.122.79:8010,
# PAC/proxy 192.168.122.79:80, WinRM on clients, bin/SWG-Agent*.exe built.
#
#   make build-swg-agent-windows
#   ./scripts/pilot/install-pilot-windows-clients.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR="${PILOT_SERVER:-http://192.168.122.79:8010}"
LAB="${LAB:-swg@192.168.122.78}"
cp "$ROOT/certs/ca.crt" "$ROOT/bin/ca.crt"

mint_code() {
  ssh -o BatchMode=yes "$LAB" "cd ~/swg-project && python3 -c \"import json,re,subprocess,urllib.request,os; root=os.path.expanduser('~/swg-project'); out=subprocess.check_output(['python3',root+'/scripts/identity/generate_jwt.py','--sub','pilot-lab','--tenant_id','global','--roles','admin'],stderr=subprocess.DEVNULL,text=True); admin=re.search(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+',out).group(0); req=urllib.request.Request('http://127.0.0.1:8010/admin/endpoints/enrollment-codes',data=json.dumps({'ttl_minutes':60,'max_uses':1}).encode(),headers={'Authorization':'Bearer '+admin,'Content-Type':'application/json'},method='POST'); print(json.loads(urllib.request.urlopen(req,timeout=15).read())['code'])\"" 2>/dev/null
}

install_one() {
  local ip="$1" user="$2" pw="$3" code="$4" label="$5"
  echo "========== ${label} (${ip}) =========="
  /tmp/winrm-venv/bin/python - "$ip" "$user" "$pw" "$code" "$SIDECAR" <<'PY'
import sys, winrm
ip, user, pw, code, server = sys.argv[1:6]
base = "http://192.168.122.1:8765"
ps = f"""
$ErrorActionPreference = 'Stop'
$dir = 'C:\\Program Files\\AI-SWG'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
foreach ($f in @('SWG-Agent.exe','SWG-Agent-CLI.exe','SWG-Agent.cmd','pilot-tray.exe','pilot-connect.exe','ca.crt')) {{
  Invoke-WebRequest -Uri ('{base}/' + $f) -OutFile (Join-Path $dir $f) -UseBasicParsing -ErrorAction SilentlyContinue
}}
Copy-Item (Join-Path $dir 'SWG-Agent.exe') (Join-Path $dir 'pilot-tray.exe') -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $dir 'SWG-Agent-CLI.exe') (Join-Path $dir 'pilot-connect.exe') -Force -ErrorAction SilentlyContinue
$stateDir = 'C:\\ProgramData\\AI-SWG\\pilot'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$env:PILOT_STATE_DIR = $stateDir
[Environment]::SetEnvironmentVariable('PILOT_STATE_DIR', $stateDir, 'Machine')
$pc = Join-Path $dir 'SWG-Agent-CLI.exe'
if (-not (Test-Path $pc)) {{ $pc = Join-Path $dir 'pilot-connect.exe' }}
& $pc enroll --code {code} --server {server}
& certutil -addstore Root (Join-Path $dir 'ca.crt') | Out-Null
& $pc install-ca --ca (Join-Path $dir 'ca.crt') --system
& $pc heartbeat
& $pc status
$launcher = Join-Path $dir 'SWG-Agent.cmd'
if (-not (Test-Path $launcher)) {{ $launcher = Join-Path $dir 'SWG-Agent.exe' }}
$runVal = '"' + $launcher + '"'
& "$env:SystemRoot\\System32\\schtasks.exe" /Delete /TN 'AI-SWG Pilot Tray' /F 2>$null | Out-Null
cmd /c "schtasks /Delete /TN `"SWG Agent`" /F >nul 2>&1"
New-ItemProperty -Path 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'SWG-Agent' -Value $runVal -PropertyType String -Force | Out-Null
cmd /c "schtasks /Create /TN `"SWG Agent`" /TR $runVal /SC ONLOGON /RL LIMITED /F"
Start-Process $launcher
Write-Output DONE
"""
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=300, operation_timeout_sec=280)
r = s.run_ps(ps)
print(r.std_out.decode("utf-8", errors="replace"))
if r.std_err:
    print("ERR", r.std_err.decode("utf-8", errors="replace")[:1200])
print("exit", r.status_code)
PY
}

pkill -f 'http.server 8765' 2>/dev/null || true
cd "$ROOT/bin"
python3 -m http.server 8765 --bind 0.0.0.0 >/tmp/pilot-http.log 2>&1 &
HTTP_PID=$!
sleep 2
curl -sf "http://127.0.0.1:8765/ca.crt" >/dev/null || { echo "HTTP server failed"; kill $HTTP_PID 2>/dev/null; exit 1; }

CODE1=$(mint_code); sleep 1
CODE2=$(mint_code)
install_one "192.168.122.11" 'Win01VM\Administrateur' 'CHANGE_ME_LAB_PASSWORD' "$CODE1" "WinVM01"
install_one "192.168.122.12" 'Win02VM\Administrator' 'CHANGE_ME_LAB_PASSWORD' "$CODE2" "WinVM02"

kill "$HTTP_PID" 2>/dev/null || true
echo "install-pilot-windows-clients: done"
