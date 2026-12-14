#!/usr/bin/env bash
# After unattended install: wait for WinRM, seed AD if needed, join, LDAP, enroll.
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

wait_tcp() {
  local ip="$1" port="$2" label="$3" tries="${4:-90}"
  echo "==> wait $label $ip:$port"
  local i
  for i in $(seq 1 "$tries"); do
    if timeout 2 bash -c "echo >/dev/tcp/${ip}/${port}" 2>/dev/null; then
      echo "OK: $label open"
      return 0
    fi
    sleep 10
  done
  echo "FAIL: $label $ip:$port still closed" >&2
  return 1
}

winrm_ps() {
  local ip="$1" user="$2" pw="$3"
  shift 3
  "$PYTHON" - "$ip" "$user" "$pw" "$@" <<'PY'
import sys, winrm
ip, user, pw = sys.argv[1:4]
ps = sys.argv[4]
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=300, operation_timeout_sec=280)
r = s.run_ps(ps)
out = (r.std_out or b"").decode("utf-8", "replace")
err = (r.std_err or b"").decode("utf-8", "replace")
print(out)
if err.strip():
    print(err[:2000], file=sys.stderr)
sys.exit(r.status_code or 0)
PY
}

echo "==> DC WinRM"
wait_tcp "$DC_IP" 5985 "DC WinRM" 120
winrm_ps "$DC_IP" "Administrator" "$DC_PASS" \
  'Write-Output ("HOST=" + $env:COMPUTERNAME); Get-ADDomain -ErrorAction SilentlyContinue | Select-Object DNSRoot,NetBIOSName | Format-List'

if ! timeout 2 bash -c "echo >/dev/tcp/${DC_IP}/389" 2>/dev/null; then
  echo "==> Promote/seed via WinRM (if firstboot missed)"
  winrm_ps "$DC_IP" "Administrator" "$DC_PASS" \
    'if (Test-Path C:\Lab\FirstBoot-DC01.ps1) { powershell -ExecutionPolicy Bypass -File C:\Lab\FirstBoot-DC01.ps1 } else { Write-Output "NO_FIRSTBOOT" }' || true
  wait_tcp "$DC_IP" 389 "LDAP" 60
fi

if [[ -f "$ROOT/scripts/pilot/seed-ad-lab.ps1" ]]; then
  echo "==> Push seed-ad-lab.ps1"
  "$PYTHON" - "$DC_IP" "Administrator" "$DC_PASS" "$ROOT/scripts/pilot/seed-ad-lab.ps1" <<'PY'
import sys, pathlib, winrm
ip, user, pw, path = sys.argv[1:5]
body = pathlib.Path(path).read_text(encoding="utf-8")
# Keep under WinRM size; script is small.
ps = f"Set-Content -Path C:\\Lab\\seed-ad-lab.ps1 -Value @'\n{body}\n'@ -Encoding UTF8; & C:\\Lab\\seed-ad-lab.ps1"
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=180, operation_timeout_sec=160)
r = s.run_ps(ps)
print((r.std_out or b"").decode("utf-8", "replace"))
sys.exit(r.status_code or 0)
PY
fi

echo "==> WIN11 WinRM"
wait_tcp "$WIN_IP" 5985 "WIN11 WinRM" 120
winrm_ps "$WIN_IP" "Administrator" "$WINVM01_PASS" \
  'if (Test-Path C:\Lab\FirstBoot-WIN11.ps1) { powershell -ExecutionPolicy Bypass -File C:\Lab\FirstBoot-WIN11.ps1 } else { Write-Output ($env:COMPUTERNAME + " " + (Get-WmiObject Win32_ComputerSystem).PartOfDomain) }' || true

echo "==> LDAP from hypervisor"
if timeout 2 bash -c "echo >/dev/tcp/${DC_IP}/389" 2>/dev/null; then
  echo "OK: LDAP ${DC_IP}:389"
else
  echo "WARN: LDAP still closed"
fi

echo "==> Keycloak LDAP on appliance (if reachable)"
if ssh -o BatchMode=yes -o ConnectTimeout=5 "swg@${SWG_MGMT_IP}" true 2>/dev/null; then
  ssh -o BatchMode=yes "swg@${SWG_MGMT_IP}" \
    "cd ~/swg-project && LAB_LDAP_URL='${LAB_LDAP_URL}' LAB_LDAP_BIND_DN='${LAB_LDAP_BIND_DN}' LAB_LDAP_BIND_PASSWORD='${LAB_LDAP_BIND_PASSWORD}' LAB_LDAP_USERS_DN='${LAB_LDAP_USERS_DN}' ./scripts/appliance/configure-lab-ldap.sh" \
    || echo "WARN: configure-lab-ldap.sh failed (appliance script may still have old defaults until rsync)"
else
  echo "WARN: cannot SSH swg@${SWG_MGMT_IP}"
fi

echo "bootstrap-amastan-lab: host side done"
echo "Enroll next: scripts/host/enroll-amastan-win11.sh"
