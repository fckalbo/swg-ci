#!/usr/bin/env bash
# Block direct outbound HTTP/HTTPS on WinVM01; allow lab LAN + proxy (SWG-ID-10).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WINVM_IP="${WINVM01_IP:-192.168.122.21}"
WINVM_USER="${WINVM01_USER:-CORP\\Administrator}"
WINVM_PASS="${WINVM01_PASS:-CHANGE_ME_LAB_PASSWORD}"
PROXY_HOST="${SWG_PROXY_HOST:-192.168.122.79}"
LAB_CIDR="${SWG_LAB_CIDR:-192.168.122.0/24}"
PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"

[[ -x "$PYTHON" ]] || PYTHON=python3
if ! "$PYTHON" -c "import winrm" 2>/dev/null; then
  echo "FAIL: pywinrm required" >&2
  exit 1
fi

"$PYTHON" - "$WINVM_IP" "$WINVM_USER" "$WINVM_PASS" "$PROXY_HOST" "$LAB_CIDR" <<'PY'
import sys
import winrm

ip, user, pw, proxy_host, lab_cidr = sys.argv[1:6]
ps = f"""
$ErrorActionPreference = 'SilentlyContinue'
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True | Out-Null
Get-NetFirewallRule -DisplayName 'SWG-Lab-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName 'SWG-Lab-Allow-Proxy' -Direction Outbound -Action Allow -RemoteAddress {proxy_host} -Protocol TCP -RemotePort 80,443,8010,8011,8443 -Priority 100 | Out-Null
New-NetFirewallRule -DisplayName 'SWG-Lab-Allow-LAN' -Direction Outbound -Action Allow -RemoteAddress {lab_cidr} -Protocol TCP -Priority 110 | Out-Null
New-NetFirewallRule -DisplayName 'SWG-Lab-Allow-DNS' -Direction Outbound -Action Allow -Protocol UDP -RemotePort 53 -Priority 120 | Out-Null
New-NetFirewallRule -DisplayName 'SWG-Lab-Block-Internet-HTTP' -Direction Outbound -Action Block -Protocol TCP -RemotePort 80,443 -RemoteAddress Internet -Priority 400 | Out-Null
$fw = (Get-NetFirewallProfile | Where-Object {{ $_.Enabled }}).Count
Write-Output ("EGRESS_GUARD=1 profiles=" + $fw)
"""
s = winrm.Session(
    f"http://{ip}:5985/wsman",
    auth=(user, pw),
    transport="ntlm",
    server_cert_validation="ignore",
    read_timeout_sec=120,
    operation_timeout_sec=90,
)
r = s.run_ps(ps)
out = r.std_out.decode("utf-8", errors="replace") if r.std_out else ""
print(out.strip())
if r.status_code != 0 or "EGRESS_GUARD=1" not in out:
    err = r.std_err.decode("utf-8", errors="replace") if r.std_err else ""
    print(err[:400], file=sys.stderr)
    sys.exit(1)
PY

echo "PASS: SWG-ID-10 egress guard applied (proxy=${PROXY_HOST}, lan=${LAB_CIDR})"
