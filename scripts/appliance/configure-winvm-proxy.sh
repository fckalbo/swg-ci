#!/usr/bin/env bash
# Enable WinVM01 system HTTP proxy for SWG-ID-01 (WinRM).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

WINVM_IP="${WINVM01_IP:-192.168.122.21}"
WINVM_USER="${WINVM01_USER:-CORP\\Administrator}"
WINVM_PASS="${WINVM01_PASS:-CHANGE_ME_LAB_PASSWORD}"
PROXY_HOST="${SWG_PROXY_HOST:-192.168.122.79}"
PROXY_PORT="${SWG_PROXY_PORT:-${PILOT_PROXY_LAN_PORT:-80}}"
PYTHON="${WINRM_PYTHON:-}"

if [[ -z "$PYTHON" ]]; then
  if [[ -x /tmp/winrm-venv/bin/python ]] && /tmp/winrm-venv/bin/python -c "import winrm" 2>/dev/null; then
    PYTHON=/tmp/winrm-venv/bin/python
  elif python3 -c "import winrm" 2>/dev/null; then
    PYTHON=python3
  else
    python3 -m venv /tmp/winrm-venv
    /tmp/winrm-venv/bin/pip install -q pywinrm
    PYTHON=/tmp/winrm-venv/bin/python
  fi
fi

if curl -sf --max-time 3 "http://${PROXY_HOST}:8010/health" >/dev/null 2>&1; then
  echo "OK: control plane http://${PROXY_HOST}:8010 (skip legacy :8011 forwarder)"
else
  echo "==> Ensure legacy pilot LAN forward (:8011)"
  "${ROOT}/scripts/appliance/ensure-pilot-lan-forward.sh" || true
  "${ROOT}/scripts/appliance/ensure-pilot-firewall.sh" || true
fi

echo "==> Configure WinVM proxy ${PROXY_HOST}:${PROXY_PORT}"
exec "$PYTHON" - "$WINVM_IP" "$WINVM_USER" "$WINVM_PASS" "$PROXY_HOST" "$PROXY_PORT" <<'PY'
import sys
import winrm

ip, user, pw, host, port = sys.argv[1:6]
proxy = f"{host}:{port}"
ps = f"""
$ErrorActionPreference = 'Stop'
$override = '<local>;localhost;127.*;192.168.122.*;*.corp.amastan.local'
$base = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
$pol = 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
New-Item -Path $pol -Force | Out-Null
Set-ItemProperty -Path $base -Name ProxyEnable -Value 1 -Type DWord
Set-ItemProperty -Path $base -Name ProxyServer -Value '{proxy}' -Type String
Set-ItemProperty -Path $base -Name ProxyOverride -Value $override -Type String
Set-ItemProperty -Path $pol -Name ProxyEnable -Value 1 -Type DWord
Set-ItemProperty -Path $pol -Name ProxyServer -Value '{proxy}' -Type String
Set-ItemProperty -Path $pol -Name ProxyOverride -Value $override -Type String
Set-ItemProperty -Path $pol -Name AutoDetect -Value 0 -Type DWord
$t = Test-NetConnection -ComputerName '{host}' -Port {port} -WarningAction SilentlyContinue
$p = Get-ItemProperty $base
Write-Output ('ProxyEnable=' + $p.ProxyEnable + ' ProxyServer=' + $p.ProxyServer)
Write-Output ('TcpTestSucceeded=' + $t.TcpTestSucceeded)
"""
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=120, operation_timeout_sec=100)
r = s.run_ps(ps)
print(r.std_out.decode().strip())
if r.status_code != 0:
    raise SystemExit(r.status_code)
PY
