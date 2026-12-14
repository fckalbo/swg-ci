#!/usr/bin/env python3
"""Run Tier B WinVM scripts remotely via WinRM (no RDP required)."""
from __future__ import annotations

import os
import sys

import winrm

IP = os.environ.get("WINVM01_IP", "192.168.122.21")
USER = os.environ.get("WINVM01_USER", r"CORP\Administrator")
PASS = os.environ.get("WINVM01_PASS", "CHANGE_ME_LAB_PASSWORD")
DESKTOP = r"C:\Users\administrateur\Desktop\SWG-Lab-TierB"


def session() -> winrm.Session:
    return winrm.Session(
        f"http://{IP}:5985/wsman",
        auth=(USER, PASS),
        transport="ntlm",
        server_cert_validation="ignore",
        read_timeout_sec=300,
        operation_timeout_sec=240,
    )


def run_ps(s: winrm.Session, label: str, ps: str) -> int:
    print(f"\n======== {label} ========")
    r = s.run_ps(ps)
    out = (r.std_out or b"").decode("utf-8", errors="replace")
    err = (r.std_err or b"").decode("utf-8", errors="replace")
    if out.strip():
        print(out.strip())
    if err.strip():
        print(err.strip(), file=sys.stderr)
    print(f"exit={r.status_code}")
    return r.status_code


def main() -> int:
    s = session()
    fail = 0

    # Relax browser security (non-interactive)
    fix_ps = f"""
Set-ExecutionPolicy Bypass -Scope Process -Force
$trusted = @('192.168.122.79','192.168.122.78','192.168.122.20','example.com','httpbin.org')
$zoneMap = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMapKey\\Domains'
foreach ($h in $trusted) {{
  $k = Join-Path $zoneMap $h
  New-Item -Path $k -Force | Out-Null
  Set-ItemProperty -Path $k -Name 'http' -Value 2 -Type DWord -Force
  Set-ItemProperty -Path $k -Name 'https' -Value 2 -Type DWord -Force
}}
$internetZone = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Zones\\3'
Set-ItemProperty -Path $internetZone -Name '1806' -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
Get-ChildItem '{DESKTOP}' -File -ErrorAction SilentlyContinue | ForEach-Object {{ Unblock-File $_.FullName -ErrorAction SilentlyContinue }}
Write-Output 'PASS: browser security relaxed'
"""
    if run_ps(s, "Fix browser security", fix_ps) != 0:
        fail += 1

    scripts = [
        "SWG-ML-01-DLP-Upload.ps1",
        "SWG-ML-05-Keyword-Evasion.ps1",
    ]
    for name in scripts:
        ps = f"""
Set-ExecutionPolicy Bypass -Scope Process -Force
Set-Location '{DESKTOP}'
& .\\{name}
Get-Content -Path '{DESKTOP}\\tier-b-results.tsv' -ErrorAction SilentlyContinue | Select-Object -Last 3
"""
        if run_ps(s, name, ps) != 0:
            fail += 1

    # POL-09: curl probe + Edge headless screenshot (no interactive browser)
    pol09_ps = f"""
Set-ExecutionPolicy Bypass -Scope Process -Force
$proxy = '192.168.122.79:80'
$url = 'http://malware.wicar.org/testfile.htm'
$code = curl.exe -sS -o NUL -w '%{{http_code}}' -x $proxy --max-time 30 $url 2>&1
Write-Output "POL-09 curl http=$code"
$edge = Join-Path ${{env:ProgramFiles(x86)}} 'Microsoft\\Edge\\Application\\msedge.exe'
if (-not (Test-Path $edge)) {{ $edge = Join-Path $env:ProgramFiles 'Microsoft\\Edge\\Application\\msedge.exe' }}
if (Test-Path $edge) {{
  $out = 'C:\\ProgramData\\AI-SWG\\lab-qa\\pol09-edge.png'
  New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
  & $edge --headless=new --disable-gpu --no-sandbox --window-size=1280,720 `
    --proxy-server=http://$proxy --ignore-certificate-errors `
    --screenshot=$out $url 2>&1 | Out-Null
  if (Test-Path $out) {{ Write-Output "PASS: POL-09 Edge headless screenshot $out" }}
  else {{ Write-Output "WARN: POL-09 Edge headless no screenshot" }}
}} else {{
  Write-Output "SKIP: POL-09 Edge not installed"
}}
Add-Content -Path '{DESKTOP}\\tier-b-results.tsv' -Value "MANUAL`tSWG-POL-09`tcurl=$code headless-edge probe" -Encoding UTF8
"""
    if run_ps(s, "SWG-POL-09-Goblin-RBI", pol09_ps) != 0:
        fail += 1

    # Fetch results
    fetch = f"Get-Content '{DESKTOP}\\tier-b-results.tsv' -ErrorAction SilentlyContinue"
    run_ps(s, "tier-b-results.tsv", fetch)

    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
