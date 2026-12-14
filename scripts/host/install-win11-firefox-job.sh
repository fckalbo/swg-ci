#!/usr/bin/env bash
# Start Firefox MSI via the agent named pipe and poll software-job.json.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"
"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" <<'PY'
import sys, time, winrm
ip, user, pw = sys.argv[1:4]
start = r"""
$ErrorActionPreference = 'Stop'
$ff = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName -match 'Firefox' } | Select-Object -First 1
if ($ff) { Write-Output ("ALREADY=" + $ff.DisplayVersion); exit 0 }
$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'swg-agent', [System.IO.Pipes.PipeDirection]::InOut)
$pipe.Connect(8000)
$w = New-Object System.IO.StreamWriter($pipe)
$w.AutoFlush = $true
$w.WriteLine('{"type":"software.install","id":"ff-job","body":{"id":"firefox"}}')
Start-Sleep -Milliseconds 400
try { $r = New-Object System.IO.StreamReader($pipe); Write-Output ('PIPE_REPLY=' + $r.ReadLine()) } catch { Write-Output 'PIPE_REPLY=none' }
$pipe.Dispose()
Write-Output STARTED
"""
poll = r"""
$j = 'C:\ProgramData\AI-SWG\pilot\software-job.json'
if (Test-Path $j) { Get-Content $j -Raw } else { Write-Output '{"phase":"missing"}' }
$ff = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName -match 'Mozilla Firefox' } | Select-Object -First 1
if ($ff) { Write-Output ("DISPLAYVERSION=" + $ff.DisplayVersion) }
"""
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=60, operation_timeout_sec=50)
r = s.run_ps(start)
out = (r.std_out or b"").decode("utf-8", "replace")
print(out)
if r.status_code:
    raise SystemExit((r.std_err or b"").decode("utf-8", "replace")[:2000] or r.status_code)
if out.startswith("ALREADY="):
    raise SystemExit(0)
deadline = time.time() + 12 * 60
last = ""
while time.time() < deadline:
    pr = s.run_ps(poll)
    text = (pr.std_out or b"").decode("utf-8", "replace").strip()
    if text != last:
        print(text)
        last = text
    if '"phase":"done"' in text.replace(" ", "") or '"phase": "done"' in text:
        if "DISPLAYVERSION=" in text:
            print("FIREFOX_OK")
            raise SystemExit(0)
    if '"phase":"error"' in text.replace(" ", "") or '"phase": "error"' in text:
        raise SystemExit("firefox job error")
    time.sleep(4)
raise SystemExit("firefox job timed out")
PY
