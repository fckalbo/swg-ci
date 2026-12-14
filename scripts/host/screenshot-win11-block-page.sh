#!/usr/bin/env bash
# Launch WIN11-01 Edge at a block URL, capture in-guest PNG + virsh framebuffer.
# Usage: screenshot-win11-block-page.sh <http://qa-block-*.test/> [workspace-png-dir]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
URL="${1:?usage: $0 http://qa-block-<ts>.test/ [outdir]}"
OUT_DIR="${2:-$ROOT/docs/audits/fable-function-states-2026-10-15}"
SHOT_PREFIX="${SHOT_PREFIX:-38-block-page}"
mkdir -p "${OUT_DIR}"

PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"
if [[ ! -x "$PYTHON" ]] || ! "$PYTHON" -c "import winrm" 2>/dev/null; then
  python3 -m venv /tmp/winrm-venv
  /tmp/winrm-venv/bin/pip install -q pywinrm
  PYTHON=/tmp/winrm-venv/bin/python
fi

PORT="${BLOCKPAGE_HTTP_PORT:-8771}"
SERVE="$ROOT/scripts/host"
if pgrep -f "http.server ${PORT}" >/dev/null 2>&1; then
  pkill -f "http.server ${PORT}" || true
  sleep 1
fi
( cd "$SERVE" && python3 -m http.server "$PORT" --bind 0.0.0.0 ) >/tmp/amastan-blockpage-http.log 2>&1 &
HTTP_PID=$!
cleanup() { kill "$HTTP_PID" 2>/dev/null || true; }
trap cleanup EXIT
sleep 1
curl -sf --max-time 3 "http://192.168.122.1:${PORT}/screenshot-win11-block-page.ps1" >/dev/null \
  || { echo "FAIL: http.server ${PORT}" >&2; exit 1; }

echo "FACT win11_url=${URL} out=${OUT_DIR}"

"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" "$PORT" "$URL" <<'PY'
import sys, winrm
ip, user, pw, port, url = sys.argv[1:6]
ps = (
    "$ErrorActionPreference='Stop';"
    "$d='C:\\Windows\\Temp\\swg-block-page'; New-Item -ItemType Directory -Force -Path $d | Out-Null;"
    f"Invoke-WebRequest -Uri 'http://192.168.122.1:{port}/screenshot-win11-block-page.ps1' "
    "-OutFile (Join-Path $d 'screenshot-win11-block-page.ps1') -UseBasicParsing;"
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $d 'screenshot-win11-block-page.ps1') "
    f"-Url '{url}' -OutDir $d"
)
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=180, operation_timeout_sec=150)
r = s.run_ps(ps)
out = (r.std_out or b"").decode("utf-8", "replace")
err = (r.std_err or b"").decode("utf-8", "replace")
print(out)
if err.strip():
    print(err[:4000], file=sys.stderr)
if r.status_code:
    raise SystemExit(r.status_code)
if "BLOCK_PAGE_SHOT_DONE" not in out:
    raise SystemExit("win11 block-page shot did not finish")
PY

# Pull in-guest files (HTML + PNG) over WinRM as base64.
"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" "$OUT_DIR" "$SHOT_PREFIX" <<'PY'
import base64, sys, winrm, os
ip, user, pw, out_dir, prefix = sys.argv[1:6]
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=120, operation_timeout_sec=100)
files = {
    r"C:\Windows\Temp\swg-block-page\win11-http.body.html": os.path.join(out_dir, prefix + "-win11-http.body.html"),
    r"C:\Windows\Temp\swg-block-page\win11-http.headers.txt": os.path.join(out_dir, prefix + "-win11-http.headers.txt"),
    r"C:\Windows\Temp\swg-block-page\win11-desktop.png": os.path.join(out_dir, prefix + "-win11-desktop.png"),
}
for remote, local in files.items():
    r = s.run_ps(
        f"if (Test-Path '{remote}') {{ [Convert]::ToBase64String([IO.File]::ReadAllBytes('{remote}')) }} else {{ 'MISSING' }}"
    )
    data = (r.std_out or b"").decode("ascii", "replace").strip()
    if not data or data == "MISSING":
        print(f"FACT pull {os.path.basename(local)}=missing")
        continue
    raw = base64.b64decode(data)
    with open(local, "wb") as f:
        f.write(raw)
    print(f"FACT pull {os.path.basename(local)}=yes bytes={len(raw)}")
PY

PPM="${OUT_DIR}/${SHOT_PREFIX}-virsh.ppm"
PNG="${OUT_DIR}/${SHOT_PREFIX}-virsh.png"
rm -f "$PPM" "$PNG"
set +e
virsh screenshot "${WIN_VM}" "$PPM"
VIRSH_RC=$?
set -e
echo "FACT virsh_screenshot_rc=${VIRSH_RC} ppm=$( [[ -f $PPM ]] && wc -c <"$PPM" | tr -d ' ' || echo missing )"
if [[ -f "$PPM" ]]; then
  python3 - "$PPM" "$PNG" <<'PY'
import sys
from pathlib import Path
src, png = Path(sys.argv[1]), Path(sys.argv[2])
raw = src.read_bytes()
if raw.startswith(b"\x89PNG\r\n\x1a\n"):
    png.write_bytes(raw)
    print("FACT virsh_format=png_magic")
    raise SystemExit(0)
if raw.startswith(b"P6"):
    rest = raw.split(b"\n", 1)[1]
    while rest.startswith(b"#") or rest.startswith(b"\n"):
        rest = rest.split(b"\n", 1)[1]
    dims, rest = rest.split(b"\n", 1)
    _maxv, rest = rest.split(b"\n", 1)
    w, h = map(int, dims.split())
    try:
        from PIL import Image
        Image.frombytes("RGB", (w, h), rest[: w * h * 3]).save(png)
        print("FACT virsh_format=ppm_converted")
        raise SystemExit(0)
    except Exception as e:
        png.with_suffix(".convert-failed.txt").write_text(f"ppm_bytes={len(raw)} dim={w}x{h} err={e}\n")
        raise SystemExit(0)
Path(str(png) + ".convert-failed.txt").write_text(f"unknown_magic={raw[:8]!r}\n")
PY
  echo "FACT virsh_png=$( [[ -f $PNG ]] && wc -c <"$PNG" | tr -d ' ' || echo missing )"
fi
echo "WIN11_BLOCK_SHOT_DONE"
