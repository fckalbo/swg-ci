#!/usr/bin/env bash
# Fix WinVM01/02 proxy + pilot CA when stack runs on lab appliance (HA PAC: 192.168.122.79:80).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GATEWAY_HOST="${SWG_LAB_GATEWAY:-192.168.122.79}"
GATEWAY_PORT="${SWG_LAB_GATEWAY_PORT:-80}"
PROXY="${GATEWAY_HOST}:${GATEWAY_PORT}"

if ! command -v /tmp/winrm-venv/bin/python >/dev/null 2>&1; then
  python3 -m venv /tmp/winrm-venv
  /tmp/winrm-venv/bin/pip install -q pywinrm
fi

echo "==> Gateway probe ${PROXY}"
if curl -sf --max-time 8 -x "http://${PROXY}" http://example.com/ >/dev/null 2>&1; then
  echo "OK: proxy forwards to example.com"
else
  code=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 "http://${GATEWAY_HOST}:${GATEWAY_PORT}/" || echo "000")
  if [[ "$code" == "000" ]]; then
    echo "ERROR: gateway not reachable at ${PROXY} — start stack on appliance: ./scripts/appliance/deploy-lab-appliance-ha.sh" >&2
    exit 1
  fi
  echo "OK: gateway responds (HTTP ${code})"
fi

pkill -f 'http.server 8765' 2>/dev/null || true
(cd "$ROOT" && python3 -m http.server 8765 --bind 0.0.0.0 >/tmp/pilot-http.log 2>&1 &)
sleep 1

fix_one() {
  local ip="$1" user="$2" pw="$3" label="$4"
  echo "========== ${label} (${ip}) =========="
  /tmp/winrm-venv/bin/python - "$ip" "$user" "$pw" "$GATEWAY_HOST" "$GATEWAY_PORT" <<'PY'
import sys, winrm
ip, user, pw, host, port = sys.argv[1:6]
proxy = f"{host}:{port}"
ps = f"""
$ErrorActionPreference = 'Stop'
$proxy = '{proxy}'
$override = '<local>;localhost;127.*;192.168.122.*;*.swg.local'
$dir = 'C:\\Program Files\\AI-SWG'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
foreach ($store in @('Cert:\\LocalMachine\\Root', 'Cert:\\CurrentUser\\Root')) {{
  Get-ChildItem $store | Where-Object {{ $_.Subject -match '(^|,)\\s*CN=(AI-SWG Pilot CA|Amastan Appliance CA|Amastan Interception CA)(,|$)' }} | ForEach-Object {{
    certutil -delstore Root $_.Thumbprint | Out-Null
    Write-Output ('Removed stale CA thumb=' + $_.Thumbprint + ' exp=' + $_.NotAfter)
  }}
}}
Invoke-WebRequest -Uri 'http://192.168.122.1:8765/certs/ca.crt' -OutFile (Join-Path $dir 'ca.crt') -UseBasicParsing
$base = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
$pol = 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
New-Item -Path $pol -Force | Out-Null
Set-ItemProperty -Path $base -Name ProxyEnable -Value 1 -Type DWord
Set-ItemProperty -Path $base -Name ProxyServer -Value $proxy -Type String
Set-ItemProperty -Path $base -Name ProxyOverride -Value $override -Type String
Set-ItemProperty -Path $pol -Name ProxyEnable -Value 1 -Type DWord
Set-ItemProperty -Path $pol -Name ProxyServer -Value $proxy -Type String
Set-ItemProperty -Path $pol -Name ProxyOverride -Value $override -Type String
Set-ItemProperty -Path $pol -Name AutoDetect -Value 0 -Type DWord
Remove-ItemProperty -Path $base -Name AutoConfigURL -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $pol -Name AutoConfigURL -ErrorAction SilentlyContinue
certutil -addstore Root (Join-Path $dir 'ca.crt') | Out-Null
$cli = Join-Path $dir 'SWG-Agent-CLI.exe'
if (Test-Path $cli) {{ & $cli install-ca --ca (Join-Path $dir 'ca.crt') --system | Out-Null }}
$found = Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object {{ $_.Subject -match '(^|,)\\s*CN=AI-SWG Pilot CA(,|$)' -or $_.Subject -match '(^|,)\\s*CN=Amastan Appliance CA(,|$)' }}
if (-not $found) {{ throw 'New pilot CA not in LocalMachine\\Root after import' }}
Write-Output ('NewCA=' + $found[-1].Subject + ' exp=' + $found[-1].NotAfter)
$t = Test-NetConnection -ComputerName '{host}' -Port {port} -WarningAction SilentlyContinue
if (-not $t.TcpTestSucceeded) {{ throw "Cannot reach proxy ${{proxy}}" }}
$cfg = Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
Write-Output ("ProxyEnable=" + $cfg.ProxyEnable + " ProxyServer=" + $cfg.ProxyServer)
Write-Output ("TcpTestSucceeded=" + $t.TcpTestSucceeded)
"""
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=180, operation_timeout_sec=160)
r = s.run_ps(ps)
out = r.std_out.decode("utf-8", errors="replace")
print(out)
if r.std_err:
    print("ERR", r.std_err.decode("utf-8", errors="replace")[:800])
if r.status_code != 0:
    raise SystemExit(r.status_code)
PY
}

fix_one "192.168.122.11" 'Win01VM\Administrateur' 'CHANGE_ME_LAB_PASSWORD' "WinVM01"
fix_one "192.168.122.12" 'Win02VM\Administrator' 'CHANGE_ME_LAB_PASSWORD' "WinVM02" || echo "WARN: WinVM02 skipped/failed"

pkill -f 'http.server 8765' 2>/dev/null || true
echo "fix-winvm-proxy: done (proxy=${PROXY})"
