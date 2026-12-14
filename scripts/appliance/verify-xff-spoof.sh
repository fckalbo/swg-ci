#!/usr/bin/env bash
# SWG-POL-08: untrusted X-Forwarded-For must not spoof client IP (sidecar rate-limit path).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR_CONTAINER="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"

inline_py='
from app import config as config_mod
from app.http_client_ip import client_ip_for_rate_limit
from starlette.requests import Request

def _req(peer="10.0.0.5", headers=None):
    hdrs = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope = {
        "type": "http", "method": "POST", "path": "/appeal",
        "headers": hdrs, "client": (peer, 12345), "server": ("test", 80),
        "scheme": "http", "query_string": b"", "root_path": "",
    }
    return Request(scope)

config_mod.TRUST_PROXY_CLIENT_IP = False
assert client_ip_for_rate_limit(_req(headers={"X-Forwarded-For": "1.2.3.4, 5.6.7.8"})) == "10.0.0.5"

config_mod.TRUST_PROXY_CLIENT_IP = True
config_mod.TRUSTED_PROXY_IPS = "10.0.0.5"
assert client_ip_for_rate_limit(_req(headers={"X-Forwarded-For": "1.2.3.4, 198.51.100.20"})) == "198.51.100.20"

print("XFF_OK")
'

if docker ps --format '{{.Names}}' | grep -q "^${SIDECAR_CONTAINER}$"; then
  if docker exec "$SIDECAR_CONTAINER" python3 -c "$inline_py" 2>/dev/null; then
    echo "PASS: SWG-POL-08 XFF spoof ignored (sidecar inline check)"
    exit 0
  fi
fi

if PYTHONPATH="$ROOT/sidecar" python3 -c "
import sys
sys.path.insert(0, '$ROOT/sidecar')
$inline_py
" 2>/dev/null; then
  echo "PASS: SWG-POL-08 XFF spoof ignored (host inline check)"
  exit 0
fi

echo "FAIL: SWG-POL-08 could not run client IP anti-spoof check" >&2
exit 1
