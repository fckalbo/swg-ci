#!/usr/bin/env bash
# WinVM01 system-proxy smoke via WinRM (SWG-ID-01, SWG-ID-10, VM-01).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WINVM_IP="${WINVM01_IP:-192.168.122.21}"
WINVM_USER="${WINVM01_USER:-CORP\\Administrator}"
WINVM_PASS="${WINVM01_PASS:-CHANGE_ME_LAB_PASSWORD}"
PROXY_HOST="${SWG_PROXY_HOST:-192.168.122.79}"
# Frozen Windows baseline: direct proxy to SWG_DATA_IP:80 (8088 was the old LAN forward).
PROXY_PORT="${SWG_PROXY_PORT:-${PILOT_PROXY_LAN_PORT:-80}}"
PYTHON="${WINRM_PYTHON:-}"

if [[ -z "$PYTHON" ]]; then
  if [[ -x /tmp/winrm-venv/bin/python ]] && /tmp/winrm-venv/bin/python -c "import winrm" 2>/dev/null; then
    PYTHON=/tmp/winrm-venv/bin/python
  elif python3 -c "import winrm" 2>/dev/null; then
    PYTHON=python3
  else
    echo "FAIL: pywinrm required (pip install pywinrm or python3 -m venv /tmp/winrm-venv)" >&2
    exit 1
  fi
fi

if ! ping -c 1 -W 2 "$WINVM_IP" >/dev/null 2>&1; then
  : # WinVM often blocks ICMP; WinRM probe below is authoritative.
fi

exec "$PYTHON" - "$ROOT" "$WINVM_IP" "$WINVM_USER" "$WINVM_PASS" "$PROXY_HOST" "$PROXY_PORT" <<'PY'
import os
import sys

root = sys.argv[1]
sys.path.insert(0, os.path.join(root, "scripts", "appliance"))
from winvm_proxy_fetch import curl_proxy_ps, parse_curl_proxy_out  # noqa: E402
import winrm

ip, user, pw, proxy_host, proxy_port = sys.argv[2:7]
proxy = f"{proxy_host}:{proxy_port}"

session = winrm.Session(
    f"http://{ip}:5985/wsman",
    auth=(user, pw),
    transport="ntlm",
    server_cert_validation="ignore",
    read_timeout_sec=180,
    operation_timeout_sec=150,
)

def curl_fetch(url: str) -> tuple[int, bool, str]:
    r = session.run_ps(curl_proxy_ps(url, proxy))
    out = r.std_out.decode("utf-8", errors="replace") if r.std_out else ""
    return parse_curl_proxy_out(out)

# SWG-ID-10: optional egress guard — applied FIRST so this run tests the current rules,
# not the ones the previous run left behind (set APPLY_EGRESS_GUARD=0 to skip)
apply_guard = os.environ.get("APPLY_EGRESS_GUARD", "1") not in ("0", "false", "no")
if apply_guard:
    guard_ps = f"""
$ErrorActionPreference = 'SilentlyContinue'
Set-NetConnectionProfile -InterfaceAlias Ethernet -NetworkCategory Private -ErrorAction SilentlyContinue
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True | Out-Null
Get-NetFirewallRule -DisplayName 'SWG-Lab-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName 'SWG-Lab-Allow-Proxy' -Direction Outbound -Action Allow -RemoteAddress {proxy_host} -Protocol TCP -RemotePort {proxy_port},80,443,8010,8011 | Out-Null
New-NetFirewallRule -DisplayName 'SWG-Lab-Allow-LAN' -Direction Outbound -Action Allow -RemoteAddress 192.168.122.0/24 -Protocol TCP | Out-Null
New-NetFirewallRule -DisplayName 'SWG-Lab-Allow-DNS' -Direction Outbound -Action Allow -Protocol UDP -RemotePort 53 | Out-Null
# Block must exclude the appliance subnet by RANGE: in Windows Firewall block beats allow, and with a
# second (Public) NIC Windows classed 192.168.122.79 as 'Internet', so the old rule blocked the proxy.
New-NetFirewallRule -DisplayName 'SWG-Lab-Block-Internet-HTTP' -Direction Outbound -Action Block -Protocol TCP -RemotePort 80,443 -RemoteAddress 0.0.0.0-126.255.255.255,128.0.0.0-192.168.121.255,192.168.123.0-255.255.255.255 | Out-Null
$fw = (Get-NetFirewallProfile | Where-Object {{ $_.Enabled }}).Count
Write-Output ("GUARD_OK profiles=" + $fw)
"""
    g = session.run_ps(guard_ps)
    if "GUARD_OK" not in (g.std_out.decode() if g.std_out else ""):
        print("WARN: egress guard apply failed", file=sys.stderr)

cfg = session.run_ps(
    f"""
$p = Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -ErrorAction SilentlyContinue
Write-Output ("ProxyEnable=" + $p.ProxyEnable + " ProxyServer=" + $p.ProxyServer)
# Plain TCP connect, 3 tries x 3 s (Test-NetConnection also pings / resolves and was flaky over WinRM).
$ok = $false
for ($i = 0; $i -lt 3 -and -not $ok; $i++) {{
  $c = New-Object System.Net.Sockets.TcpClient
  try {{ $ok = $c.ConnectAsync('{proxy_host}', {proxy_port}).Wait(3000) -and $c.Connected }} catch {{ $ok = $false }} finally {{ $c.Dispose() }}
  if (-not $ok) {{ Start-Sleep -Seconds 1 }}
}}
Write-Output ("TcpTestSucceeded=" + $ok)
"""
).std_out.decode("utf-8", errors="replace")

if proxy not in cfg or "ProxyEnable=1" not in cfg.replace(" ", ""):
    print(f"FAIL: SWG-ID-01 proxy misconfigured: {cfg.strip()[:200]}", file=sys.stderr)
    sys.exit(1)
if "TcpTestSucceeded=True" not in cfg.replace(" ", ""):
    print(f"FAIL: SWG-ID-01 cannot reach proxy TCP {proxy} ({cfg.strip()[:200]!r})", file=sys.stderr)
    sys.exit(1)
print(f"PASS: SWG-ID-01 proxy configured ({proxy})")

code, blocked, detail = curl_fetch("https://example.com/")
if code == 200 and not blocked:
    print(f"PASS: VM-01 allow {detail}")
else:
    print(f"FAIL: VM-01 allow {detail}", file=sys.stderr)
    sys.exit(1)


bypass = session.run_ps(
    'curl.exe -sS -o NUL -w "DIRECT=%{http_code}" --max-time 15 https://example.com/ 2>&1'
).std_out.decode("utf-8", errors="replace").strip()
if "DIRECT=200" in bypass:
    print(f"WARN: SWG-ID-10 direct bypass allowed ({bypass})")
else:
    print(f"PASS: SWG-ID-10 direct bypass blocked or failed ({bypass})")

print("PASS: verify-winvm-proxy.sh ok")
PY
