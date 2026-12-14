#!/usr/bin/env bash
# From hypervisor: WinRM raw CONNECT chatgpt.com via data proxy — expect 403 RBI HTML.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
OUT_DIR="${1:-$ROOT/docs/audits/dlp-future-container-2026-10-27/win11-chatgpt-rbi-connect-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUT_DIR"

PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"
if [[ ! -x "$PYTHON" ]] || ! "$PYTHON" -c "import winrm" 2>/dev/null; then
  python3 -m venv /tmp/winrm-venv
  /tmp/winrm-venv/bin/pip install -q pywinrm
  PYTHON=/tmp/winrm-venv/bin/python
fi

echo "FACT win11=${WIN_IP} user=${WINVM01_USER} out=${OUT_DIR}"

"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" "$SWG_PROXY_HOST" "$SWG_PROXY_PORT" "$OUT_DIR" <<'PY'
import base64
import os
import sys

import winrm

ip, user, pw, phost, pport, outdir = sys.argv[1:7]
ps = r"""
$ErrorActionPreference='Continue'
$d='C:\Windows\Temp\swg-chatgpt-rbi'
New-Item -ItemType Directory -Force -Path $d | Out-Null
$tcp = New-Object System.Net.Sockets.TcpClient
$tcp.Connect('192.168.122.79',80)
$stream = $tcp.GetStream()
$stream.ReadTimeout = 8000
$req = [Text.Encoding]::ASCII.GetBytes("CONNECT chatgpt.com:443 HTTP/1.1`r`nHost: chatgpt.com:443`r`n`r`n")
$stream.Write($req,0,$req.Length)
$buf = New-Object byte[] 65536
$ms = New-Object System.IO.MemoryStream
try {
  while ($true) {
    $n = $stream.Read($buf,0,$buf.Length)
    if ($n -le 0) { break }
    $ms.Write($buf,0,$n)
    if ($ms.Length -gt 2500) { break }
  }
} catch {}
$raw = [Text.Encoding]::UTF8.GetString($ms.ToArray())
[IO.File]::WriteAllText((Join-Path $d 'win11-connect.raw.txt'), $raw)
Write-Output ('CONNECT_BYTES=' + $ms.Length)
$head = (($raw -split "`r`n")[0])
Write-Output ('CONNECT_HEAD=' + $head)
if ($raw -match 'Isolated secure session') { Write-Output 'CONNECT_RBI=yes' } else { Write-Output 'CONNECT_RBI=no' }
if ($raw -match '4443') { Write-Output 'CONNECT_GOBLIN_RBI=yes' } else { Write-Output 'CONNECT_GOBLIN_RBI=no' }
try {
  & curl.exe -sS -x http://192.168.122.79:80 -m 15 -D (Join-Path $d 'win11-curl.headers.txt') -o (Join-Path $d 'win11-curl.body.html') http://chatgpt.com/
  Write-Output ('CURL_HTTP_EXIT=' + $LASTEXITCODE)
} catch {
  Write-Output ('CURL_ERR=' + $_.Exception.Message)
}
Write-Output 'WIN11_CONNECT_DONE'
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
out = (r.std_out or b"").decode("utf-8", "replace")
err = (r.std_err or b"").decode("utf-8", "replace")
print(out)
if err.strip():
    print(err[:1500], file=sys.stderr)
if "WIN11_CONNECT_DONE" not in out:
    raise SystemExit("connect probe incomplete")

pull = (
    "$d='C:\\Windows\\Temp\\swg-chatgpt-rbi';"
    "foreach ($f in @('win11-connect.raw.txt','win11-curl.body.html','win11-curl.headers.txt')) {"
    " $p=Join-Path $d $f; if (Test-Path $p) {"
    "  $b=[Convert]::ToBase64String([IO.File]::ReadAllBytes($p));"
    "  Write-Output ('FILE='+$f); Write-Output $b; Write-Output 'ENDFILE'"
    " } }"
)
r2 = s.run_ps(pull)
raw = (r2.std_out or b"").decode("ascii", "replace")
cur = None
buf = []
for line in raw.splitlines():
    if line.startswith("FILE="):
        cur = line.split("=", 1)[1].strip()
        buf = []
    elif line.strip() == "ENDFILE" and cur:
        data = base64.b64decode("".join(buf))
        path = os.path.join(outdir, f"win11-chatgpt-{cur}")
        open(path, "wb").write(data)
        print(f"FACT pull {os.path.basename(path)}=yes bytes={len(data)}")
        cur = None
        buf = []
    elif cur is not None:
        buf.append(line.strip())

if "CONNECT_RBI=yes" not in out:
    raise SystemExit(2)
print("WIN11_CHATGPT_CONNECT_RBI_OK")
PY

echo "===CONNECT==="
head -c 2000 "${OUT_DIR}/win11-chatgpt-win11-connect.raw.txt" 2>/dev/null || true
echo
if [[ -f "${OUT_DIR}/win11-chatgpt-win11-curl.headers.txt" ]]; then
  echo "===CURL_HEADERS==="
  head -c 800 "${OUT_DIR}/win11-chatgpt-win11-curl.headers.txt"
  echo
fi
ls -la "$OUT_DIR"
