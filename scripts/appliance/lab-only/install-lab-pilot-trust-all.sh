#!/usr/bin/env bash
# Install pilot CA trust + proxy boot ensure across the KVM lab.
#   - Appliance SSH (192.168.122.78): user CA + systemd swg-ensure-proxy
#   - Windows servers/clients: machine Root store via WinRM
#   - WinVM01/02: proxy settings + CA (lab gateway 192.168.122.79:80)
#
#   ./scripts/appliance/install-lab-pilot-trust-all.sh
set -euo pipefail

# Lab-only: refuse production environments
_env="${ENVIRONMENT:-${SWG_ENVIRONMENT:-}}"
if [[ -f "$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)/.env" ]]; then
  _root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
  _env_line="$(grep -E '^(ENVIRONMENT|SWG_ENVIRONMENT)=' "${_root}/.env" 2>/dev/null | head -1 || true)"
  if [[ -n "${_env_line}" ]]; then eval "${_env_line}"; fi
  _env="${ENVIRONMENT:-${SWG_ENVIRONMENT:-${_env}}}"
fi
case "${_env,,}" in
  production|prod)
    echo "REFUSED: lab-only trust-all must not run in production." >&2
    exit 2
    ;;
esac


ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

APPLIANCE="${SWG_APPLIANCE:-swg@192.168.122.79}"
APPLIANCE_IP="${SWG_APPLIANCE_IP:-192.168.122.79}"
GATEWAY_HOST="${SWG_LAB_GATEWAY:-192.168.122.79}"
GATEWAY_PORT="${SWG_LAB_GATEWAY_PORT:-80}"
PROXY="${GATEWAY_HOST}:${GATEWAY_PORT}"
SUDO_PASS="${SWG_SUDO_PASS:-CHANGE_ME_LAB_PASSWORD}"
HTTP_BIND="${SWG_CA_HTTP_BIND:-192.168.122.1}"

section() { printf '\n==> %s\n' "$1"; }

ensure_winrm() {
  if ! command -v /tmp/winrm-venv/bin/python >/dev/null 2>&1; then
    python3 -m venv /tmp/winrm-venv
    /tmp/winrm-venv/bin/pip install -q pywinrm
  fi
}

sync_ca_from_appliance() {
  section "Sync pilot CA from appliance"
  scp -o BatchMode=yes "${APPLIANCE}:~/swg-project/certs/ca.crt" "${ROOT}/certs/ca.crt"
  mkdir -p "${ROOT}/bin" "${ROOT}/lab-share"
  cp "${ROOT}/certs/ca.crt" "${ROOT}/bin/ca.crt"
  ssh -o BatchMode=yes "${APPLIANCE}" "mkdir -p ~/swg-lab-share && cp ~/swg-project/certs/ca.crt ~/swg-lab-share/ca.crt && cp ~/swg-project/certs/ca.crt ~/swg-lab-share/SWG-pilot-ca.crt"
  echo "OK: ca.crt synced locally + appliance lab share"
}

install_appliance_linux() {
  section "Appliance Linux trust + boot ensure"
  ssh -o BatchMode=yes "${APPLIANCE}" "cd ~/swg-project && chmod +x scripts/pilot/install-pilot-ca.sh scripts/appliance/install-ensure-proxy-service.sh 2>/dev/null; ./scripts/pilot/install-pilot-ca.sh" || true
  local systemd_ok=0
  if ssh -o BatchMode=yes "${APPLIANCE}" "sudo -n true" 2>/dev/null; then
    ssh -o BatchMode=yes "${APPLIANCE}" "cd ~/swg-project && sudo ./scripts/appliance/install-ensure-proxy-service.sh" && systemd_ok=1
  elif [[ -n "${SUDO_PASS}" ]]; then
    # F-133: sudo password on ssh stdin (never echo '<secret>' in the remote argv).
    _sudo_dir="$(mktemp -d "${TMPDIR:-/tmp}/amastan-sudo.XXXXXX")"
    chmod 700 "${_sudo_dir}"
    printf '%s\n' "${SUDO_PASS}" >"${_sudo_dir}/pass"
    chmod 600 "${_sudo_dir}/pass"
    # shellcheck disable=SC2029
    ssh -o BatchMode=yes "${APPLIANCE}" \
      "cd ~/swg-project && sudo -S -p '' ./scripts/appliance/install-ensure-proxy-service.sh" \
      <"${_sudo_dir}/pass" && systemd_ok=1 || true
    rm -rf "${_sudo_dir}"
  fi
  if [[ "${systemd_ok}" != "1" ]]; then
    echo "WARN: systemd swg-ensure-proxy not installed (sudo failed on appliance)." >&2
    section "Appliance @reboot cron fallback (no sudo)"
    ssh -o BatchMode=yes "${APPLIANCE}" "bash -s" <<'REMOTE'
set -euo pipefail
MARKER='lab-appliance-ensure-proxy.sh'
CRON_LINE='@reboot sleep 120 && cd /home/swg/swg-project && ./scripts/appliance/lab-appliance-ensure-proxy.sh >> /home/swg/ensure-proxy.log 2>&1'
( crontab -l 2>/dev/null | grep -vF "${MARKER}" || true
  echo "${CRON_LINE}  # ${MARKER}"
) | crontab -
crontab -l | grep -F "${MARKER}" || exit 1
echo "OK: @reboot cron installed for swg user"
REMOTE
  fi
  ssh -o BatchMode=yes "${APPLIANCE}" "chmod 644 ~/swg-project/certs/server.key 2>/dev/null || true"
}

install_windows_ca() {
  local ip="$1" user="$2" pw="$3" label="$4"
  local set_proxy="${5:-0}"
  section "${label} (${ip}) — pilot CA${set_proxy:+ + proxy}"
  /tmp/winrm-venv/bin/python - "$ip" "$user" "$pw" "$label" "$set_proxy" "$GATEWAY_HOST" "$GATEWAY_PORT" "$HTTP_BIND" <<'PY'
import sys, winrm
ip, user, pw, label, set_proxy, host, port, http_bind = sys.argv[1:9]
proxy = f"{host}:{port}"
ca_url = f"http://{http_bind}:8765/certs/ca.crt"
proxy_block = ""
if set_proxy == "1":
    proxy_block = f"""
$override = '<local>;localhost;127.*;192.168.122.*;*.swg.local'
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
Remove-ItemProperty -Path $base -Name AutoConfigURL -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $pol -Name AutoConfigURL -ErrorAction SilentlyContinue
$t = Test-NetConnection -ComputerName '{host}' -Port {port} -WarningAction SilentlyContinue
if (-not $t.TcpTestSucceeded) {{ throw "Cannot reach proxy {proxy}" }}
Write-Output ("ProxyServer=" + (Get-ItemProperty $base).ProxyServer)
"""
ps = f"""
$ErrorActionPreference = 'Stop'
$dir = 'C:\\Program Files\\AI-SWG'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
foreach ($store in @('Cert:\\LocalMachine\\Root', 'Cert:\\CurrentUser\\Root')) {{
  Get-ChildItem $store | Where-Object {{ $_.Subject -match 'AI-SWG|SWG Pilot' }} | ForEach-Object {{
    certutil -delstore Root $_.Thumbprint | Out-Null
    Write-Output ('Removed stale CA thumb=' + $_.Thumbprint)
  }}
}}
Invoke-WebRequest -Uri '{ca_url}' -OutFile (Join-Path $dir 'ca.crt') -UseBasicParsing
certutil -addstore Root (Join-Path $dir 'ca.crt') | Out-Null
$cli = Join-Path $dir 'SWG-Agent-CLI.exe'
if (Test-Path $cli) {{ & $cli install-ca --ca (Join-Path $dir 'ca.crt') --system | Out-Null }}
$found = Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object {{ $_.Subject -match 'AI-SWG|SWG' }}
if (-not $found) {{ throw 'CA not found in LocalMachine\\Root after import' }}
Write-Output ('CA=' + $found[0].Subject)
{proxy_block}
"""
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=180, operation_timeout_sec=160)
r = s.run_ps(ps)
out = r.std_out.decode("utf-8", errors="replace")
print(out.strip())
if r.std_err:
    err = r.std_err.decode("utf-8", errors="replace")
    if err.strip():
        print("ERR", err[:600])
if r.status_code != 0:
    raise SystemExit(f"{label} failed exit {r.status_code}")
PY
}

start_ca_http() {
  pkill -f 'http.server 8765' 2>/dev/null || true
  (cd "${ROOT}" && python3 -m http.server 8765 --bind 0.0.0.0 >/tmp/pilot-ca-http.log 2>&1 &)
  sleep 1
  curl -sf "http://127.0.0.1:8765/certs/ca.crt" >/dev/null || {
    echo "ERROR: local CA HTTP server failed" >&2
    exit 1
  }
}

stop_ca_http() {
  pkill -f 'http.server 8765' 2>/dev/null || true
}

main() {
  ensure_winrm
  sync_ca_from_appliance
  install_appliance_linux
  start_ca_http
  trap stop_ca_http EXIT

  install_windows_ca "192.168.122.10" 'SWG\Administrateur' 'CHANGE_ME_LAB_PASSWORD' "DC01 (WinServer)" 0 || \
    echo "WARN: DC01 CA install failed" >&2
  install_windows_ca "192.168.122.13" 'SWG\Administrateur' 'CHANGE_ME_LAB_PASSWORD' "Exchange" 0 || \
    echo "WARN: Exchange CA install failed" >&2
  install_windows_ca "192.168.122.11" 'Win01VM\Administrateur' 'CHANGE_ME_LAB_PASSWORD' "WinVM01 client" 1 || \
    echo "WARN: WinVM01 install failed" >&2
  install_windows_ca "192.168.122.12" 'Win02VM\Administrator' 'CHANGE_ME_LAB_PASSWORD' "WinVM02 client" 1 || \
    echo "WARN: WinVM02 install failed" >&2

  section "Done"
  echo "Pilot CA installed on appliance + DC01 + Exchange + WinVM01/02"
  echo "Proxy ${PROXY} set on WinVM01/02"
  echo "Lab share: \\\\${APPLIANCE_IP}\\swg-lab\\ca.crt"
}

main "$@"
