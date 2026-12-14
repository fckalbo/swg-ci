#!/usr/bin/env bash
# ForceCommand-safe: CONNECT via data proxy and dump origin/MITM leaf vs Pilot CA.
# Does not change policy. Default host example.com.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
PROXY_HOST="${PROXY_HOST:-192.168.122.79}"
PROXY_PORT="${PROXY_PORT:-80}"
CA_CRT="${SWG_CA_CRT:-$ROOT/certs/ca.crt}"
if [[ $# -eq 0 ]]; then
  HOSTS=(example.com)
else
  HOSTS=("$@")
fi

if [[ ! -f "${CA_CRT}" ]]; then
  echo "FACT ca_crt=MISSING"
else
  echo -n "FACT ca_subject="
  openssl x509 -in "${CA_CRT}" -noout -subject -nameopt RFC2253
  echo -n "FACT ca_sha256="
  openssl x509 -in "${CA_CRT}" -noout -fingerprint -sha256
fi

python3 - "${PROXY_HOST}" "${PROXY_PORT}" "${CA_CRT}" "${HOSTS[@]}" <<'PY'
import hashlib, socket, ssl, subprocess, sys, tempfile, os

proxy_host, proxy_port, ca_crt = sys.argv[1], int(sys.argv[2]), sys.argv[3]
hosts = sys.argv[4:] or ["example.com"]

def colon_sha(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in hashlib.sha256(raw).digest())

def openssl_fields(der: bytes) -> dict:
    with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as f:
        f.write(der)
        path = f.name
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-inform", "DER", "-in", path, "-noout",
             "-subject", "-issuer", "-fingerprint", "-sha256", "-nameopt", "RFC2253"],
            text=True, stderr=subprocess.STDOUT,
        )
    finally:
        os.unlink(path)
    fields = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip().lower()] = v.strip()
    return fields

def connect_leaf(host: str, port: int = 443):
    s = socket.create_connection((proxy_host, proxy_port), 10)
    req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()
    s.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 8192:
        chunk = s.recv(1024)
        if not chunk:
            break
        buf += chunk
    first = buf.split(b"\r\n", 1)[0].decode("latin1", "replace")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ss = ctx.wrap_socket(s, server_hostname=host)
    der = ss.getpeercert(binary_form=True)
    ss.close()
    return first, der

for host in hosts:
    try:
        status, der = connect_leaf(host)
    except Exception as e:
        print(f"FACT host={host} connect_error={e}")
        continue
    fields = openssl_fields(der)
    leaf_sha = colon_sha(der)
    print(f"FACT host={host} connect_status={status!r}")
    print(f"FACT host={host} subject={fields.get('subject', '')}")
    print(f"FACT host={host} issuer={fields.get('issuer', '')}")
    print(f"FACT host={host} leaf_sha256={leaf_sha}")
    print(f"FACT host={host} openssl_fp={fields.get('sha256 fingerprint', '')}")
    verify = "n/a"
    if os.path.isfile(ca_crt):
        with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as f:
            f.write(der)
            path = f.name
        try:
            p = subprocess.run(
                ["openssl", "verify", "-CAfile", ca_crt, "-inform", "DER", path],
                text=True, capture_output=True,
            )
            verify = (p.stdout + p.stderr).strip().replace("\n", " ")[:240]
        finally:
            os.unlink(path)
    print(f"FACT host={host} openssl_verify={verify}")
PY
