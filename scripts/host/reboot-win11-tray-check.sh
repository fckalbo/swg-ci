#!/usr/bin/env bash
# Reboot WIN11-01 and confirm service + tray come back.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"
echo "==> reboot WIN11-01"
"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" <<'PY' || true
import sys, winrm
ip, user, pw = sys.argv[1:4]
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=30)
try:
    s.run_ps("Restart-Computer -Force")
except Exception as e:
    print(e)
PY
echo "==> wait for WinRM"
ok=0
for i in $(seq 1 40); do
  sleep 8
  if "$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" <<'PY'
import sys, winrm
ip, user, pw = sys.argv[1:4]
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=30, operation_timeout_sec=20)
r = s.run_ps("Write-Output UP")
print((r.std_out or b"").decode())
raise SystemExit(0 if r.status_code == 0 else 1)
PY
  then
    ok=1
    break
  fi
  echo "  retry $i"
done
[[ "$ok" == 1 ]] || { echo "FAIL: WinRM did not return" >&2; exit 1; }
sleep 45
"$ROOT/scripts/host/verify-win11-tray-persist.sh"
