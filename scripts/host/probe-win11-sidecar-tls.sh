#!/usr/bin/env bash
# Prove WIN11 verifies https://192.168.122.79:8443/health using the lab CA file
# as an extra store (curl.exe/Schannel ignores --cacert). Does not import a Root.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
PYTHON="${WINRM_PYTHON:-/tmp/winrm-venv/bin/python}"
CA_FILE="${SWG_CA_FILE:-/tmp/appliance-ca.crt}"
if [[ ! -s "$CA_FILE" ]]; then
  scp -O -o BatchMode=yes swg@192.168.122.78:/home/swg/swg-project/certs/ca.crt "$CA_FILE"
fi
CA_PEM="$(cat "$CA_FILE")"
"$PYTHON" - "$WIN_IP" "$WINVM01_USER" "$WINVM01_PASS" "$CA_PEM" <<'PY'
import sys, winrm
ip, user, pw, ca = sys.argv[1:5]
b64 = "".join(line.strip() for line in ca.splitlines() if "BEGIN" not in line and "END" not in line)
ps = r"""
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$b64 = '""" + b64 + r"""'
$caBytes = [Convert]::FromBase64String($b64)
$ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,$caBytes)
Add-Type -TypeDefinition @"
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class SwgTls8443 {
  public static string WantIssuer;
  public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
    return cert != null && cert.Issuer == WantIssuer;
  }
  public static void Install(string issuer) {
    WantIssuer = issuer;
    ServicePointManager.ServerCertificateValidationCallback = Check;
  }
}
"@
[SwgTls8443]::Install($ca.Subject)
$req = [Net.HttpWebRequest]::Create('https://192.168.122.79:8443/health')
$req.Timeout = 10000
$resp = $req.GetResponse()
$sr = New-Object IO.StreamReader($resp.GetResponseStream())
$body = $sr.ReadToEnd()
$sr.Close(); $resp.Close()
Write-Output $body
if ($body -notmatch '"status"\s*:\s*"ok"') { throw "bad health $body" }
Write-Output ('WIN11_TLS_OK issuer=' + $ca.Subject)
"""
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=60, operation_timeout_sec=50)
r = s.run_ps(ps)
out = (r.std_out or b"").decode("utf-8", "replace")
err = (r.std_err or b"").decode("utf-8", "replace")
print(out)
if err.strip():
    print(err[:2500], file=sys.stderr)
if r.status_code:
    raise SystemExit(r.status_code)
if "WIN11_TLS_OK" not in out:
    raise SystemExit("win11 tls probe failed")
PY
echo OK
