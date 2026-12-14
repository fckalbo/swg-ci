#!/usr/bin/env bash
# Add a staged CA PEM to WIN11-01 Local Machine Root, then delete the old root by SHA-256.
# Never delstore by CN. Never import Browser GUI Test CA.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
PEM="${1:?usage: $0 staged.pem OLD_SHA256}"
OLD_FP="${2:?old SHA-256 fingerprint (colon or hex)}"
[[ -s "$PEM" ]] || { echo "FAIL: missing PEM $PEM" >&2; exit 1; }
SUBJ="$(openssl x509 -in "$PEM" -noout -subject -nameopt RFC2253 || true)"
if [[ "$SUBJ" == *"Browser GUI Test CA"* ]]; then
  echo "FAIL: refuse importing Test CA as Root (${SUBJ})" >&2
  exit 2
fi
NEW_FP="$(openssl x509 -in "$PEM" -noout -fingerprint -sha256 | sed 's/^.*=//' | tr 'a-f' 'A-F')"
echo "staged_subject=${SUBJ}"
echo "staged_sha256=${NEW_FP}"
echo "old_sha256=${OLD_FP}"

PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"
if [[ ! -x "$PYTHON" ]] || ! "$PYTHON" -c "import winrm" 2>/dev/null; then
  python3 -m venv /tmp/winrm-venv
  /tmp/winrm-venv/bin/pip install -q pywinrm
  PYTHON=/tmp/winrm-venv/bin/python
fi

PORT="${ROOT_HTTP_PORT:-8771}"
SERVE="$(mktemp -d /tmp/swg-staged-ca.XXXXXX)"
cp -f "$PEM" "$SERVE/staged-ca.crt"
if pgrep -f "http.server ${PORT}" >/dev/null 2>&1; then
  pkill -f "http.server ${PORT}" || true
  sleep 1
fi
( cd "$SERVE" && python3 -m http.server "$PORT" --bind 0.0.0.0 ) >/tmp/amastan-staged-ca-http.log 2>&1 &
HTTP_PID=$!
cleanup() { kill "$HTTP_PID" 2>/dev/null || true; rm -rf "$SERVE"; }
trap cleanup EXIT
sleep 1
curl -sf --max-time 3 "http://192.168.122.1:${PORT}/staged-ca.crt" >/dev/null \
  || { echo "FAIL: http.server ${PORT}" >&2; exit 1; }

"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" "$PORT" "$OLD_FP" "$NEW_FP" <<'PY'
import sys, winrm
ip, user, pw, port, old_fp, new_fp = sys.argv[1:7]
ps = r"""
$ErrorActionPreference='Stop'
$old = '%s'.ToUpper().Replace(' ','').Replace(':','')
$new = '%s'.ToUpper().Replace(' ','').Replace(':','')
$pem = 'C:\Windows\Temp\staged-ca.crt'
Invoke-WebRequest -Uri 'http://192.168.122.1:%s/staged-ca.crt' -OutFile $pem -UseBasicParsing
$txt = Get-Content $pem -Raw
if ($txt -match 'Browser GUI Test CA') { throw 'refuse Test CA' }
certutil -addstore -f Root $pem | Out-Null
function Get-Sha256Hex([System.Security.Cryptography.X509Certificates.X509Certificate2]$c) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { -join ($sha.ComputeHash($c.RawData) | ForEach-Object { $_.ToString('X2') }) }
  finally { $sha.Dispose() }
}
$deleted = 0
Get-ChildItem Cert:\LocalMachine\Root | ForEach-Object {
  $h = Get-Sha256Hex $_
  if ($h -eq $old) {
    certutil -delstore Root $_.Thumbprint | Out-Null
    $deleted++
  }
}
$haveNew = 0
$haveOld = 0
$cns = @()
Get-ChildItem Cert:\LocalMachine\Root | ForEach-Object {
  $h = Get-Sha256Hex $_
  $cn = $_.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
  if ($cn -match 'AI-SWG|SWG Pilot|Browser GUI Test CA') { $cns += "$cn $h" }
  if ($h -eq $new) { $haveNew++ }
  if ($h -eq $old) { $haveOld++ }
}
Write-Output ("DELETED_OLD={0}" -f $deleted)
Write-Output ("HAVE_NEW={0}" -f $haveNew)
Write-Output ("HAVE_OLD={0}" -f $haveOld)
Write-Output ("SWG_ROOTS={0}" -f ($cns -join ' | '))
if ($haveNew -lt 1) { throw 'staged CA not in Root after addstore' }
if ($haveOld -gt 0) { throw 'old SHA-256 still in Root' }
Write-Output ROOT_REPLACE_DONE
""" % (old_fp, new_fp, port)
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=120, operation_timeout_sec=100)
r = s.run_ps(ps)
out = (r.std_out or b"").decode("utf-8", "replace")
err = (r.std_err or b"").decode("utf-8", "replace")
print(out)
if err.strip():
    print(err[:2500], file=sys.stderr)
if r.status_code:
    raise SystemExit(r.status_code)
if "ROOT_REPLACE_DONE" not in out:
    raise SystemExit("root replace did not finish")
PY
echo OK
