#!/usr/bin/env bash
# Deploy Tier B WinVM PowerShell scripts to Desktop + ProgramData shared folder.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC="$ROOT/scripts/appliance/tier-b-winvm"
WINVM_IP="${WINVM01_IP:-192.168.122.21}"
WINVM_USER="${WINVM01_USER:-CORP\\Administrator}"
WINVM_PASS="${WINVM01_PASS:-CHANGE_ME_LAB_PASSWORD}"
DESKTOP_DIR='C:\Users\administrateur\Desktop\SWG-Lab-TierB'
SHARED_DIR='C:\ProgramData\AI-SWG\lab-qa\tier-b'
PYTHON="${WINRM_PYTHON:-}"

if [[ -z "$PYTHON" ]]; then
  if [[ -x /tmp/winrm-venv/bin/python ]]; then PYTHON=/tmp/winrm-venv/bin/python
  elif python3 -c "import winrm" 2>/dev/null; then PYTHON=python3
  else echo "FAIL: install pywinrm (python3 -m venv /tmp/winrm-venv && pip install pywinrm)" >&2; exit 1
  fi
fi

exec "$PYTHON" - "$SRC" "$WINVM_IP" "$WINVM_USER" "$WINVM_PASS" "$DESKTOP_DIR" "$SHARED_DIR" <<'PY'
import os
import sys
import uuid

import winrm

src, ip, user, pw, desktop, shared = sys.argv[1:7]
session = winrm.Session(
    f"http://{ip}:5985/wsman",
    auth=(user, pw),
    transport="ntlm",
    server_cert_validation="ignore",
    read_timeout_sec=300,
    operation_timeout_sec=240,
)


def ensure_dir(path: str) -> None:
    session.run_ps(f"New-Item -ItemType Directory -Force -Path '{path}' | Out-Null")


def write_text_file(target: str, content: str) -> None:
    # WinRM-safe: write line-by-line via Add-Content (avoids huge one-liner limits).
    session.run_ps(f"Remove-Item -Force -ErrorAction SilentlyContinue '{target}'")
    lines = content.splitlines()
    for i, line in enumerate(lines):
        # Escape single quotes for PowerShell single-quoted strings
        safe = line.replace("'", "''")
        if i == 0:
            ps = f"Set-Content -Path '{target}' -Value '{safe}' -Encoding UTF8"
        else:
            ps = f"Add-Content -Path '{target}' -Value '{safe}' -Encoding UTF8"
        r = session.run_ps(ps)
        if r.status_code != 0:
            err = (r.std_err or b"").decode("utf-8", errors="replace")
            raise SystemExit(f"write failed {target} line {i}: {err}")


files = []
for name in sorted(os.listdir(src)):
    path = os.path.join(src, name)
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as f:
            files.append((name, f.read()))

for target_dir in (desktop, shared):
    ensure_dir(target_dir)
    for name, text in files:
        write_text_file(f"{target_dir}\\{name}", text)
    print(f"PASS: deployed {len(files)} files to {target_dir}")

listing = session.run_ps(f"Get-ChildItem '{desktop}' | Select-Object -ExpandProperty Name")
print("Desktop contents:")
print(listing.std_out.decode("utf-8", errors="replace").strip())
PY
