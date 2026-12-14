#!/usr/bin/env bash
# Force-kill SWGAgent on WIN11-01 and wait for SCM restart. Not a fourth binary.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"
if [[ ! -x "$PYTHON" ]] || ! "$PYTHON" -c "import winrm" 2>/dev/null; then
  python3 -m venv /tmp/winrm-venv
  /tmp/winrm-venv/bin/pip install -q pywinrm
  PYTHON=/tmp/winrm-venv/bin/python
fi

"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" <<'PY'
import sys, time, winrm
ip, user, pw = sys.argv[1:4]
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=60, operation_timeout_sec=50)

def ps(script):
    r = s.run_ps(script)
    out = (r.std_out or b"").decode("utf-8", "replace")
    err = (r.std_err or b"").decode("utf-8", "replace")
    if r.status_code:
        raise SystemExit(f"winrm {r.status_code}: {out}\n{err[:1500]}")
    return out

fail = ps("sc.exe qfailure SWGAgent")
print(fail)
marker = fail.upper()
if "5000" not in fail and "RESTART" not in marker and "REDEMARR" not in marker and "REDÉMARR" not in fail.upper():
    ps("sc.exe failure SWGAgent reset= 86400 actions= restart/5000/restart/5000/restart/60000")
    fail = ps("sc.exe qfailure SWGAgent")
    print(fail)
    marker = fail.upper()
    if "5000" not in fail and "RESTART" not in marker and "REDEMARR" not in marker:
        raise SystemExit("FAIL: sc qfailure missing restart actions")
old = ps("(Get-CimInstance Win32_Service -Filter \"Name='SWGAgent'\").ProcessId").strip()
print("OLD_PID=" + old)
if not old.isdigit() or old == "0":
    raise SystemExit("FAIL: no service pid")
ps(f"Stop-Process -Id {old} -Force")
new = ""
for _ in range(20):
    time.sleep(1)
    new = ps("(Get-CimInstance Win32_Service -Filter \"Name='SWGAgent'\").ProcessId").strip()
    if new.isdigit() and new not in ("0", old):
        break
print("NEW_PID=" + new)
if new == old or not new.isdigit() or new == "0":
    raise SystemExit("FAIL: service did not restart")
pipe = ps("Test-Path '\\\\.\\pipe\\swg-agent'").strip()
print("PIPE=" + pipe)
if pipe.lower() != "true":
    raise SystemExit("FAIL: pipe missing after recover")
print("SCM_RECOVER_OK")
PY
