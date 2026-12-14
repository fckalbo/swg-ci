#!/usr/bin/env bash
# Probe live data-plane CONNECT chatgpt.com — expect 403 RBI fail-closed HTML (E1), not 200 tunnel.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/scripts/lib/lab-env.sh" 2>/dev/null || true
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
HOST="${1:-chatgpt.com}"
OUT="${2:-/tmp/chatgpt-connect-rbi.txt}"

echo "==> repair dataplane (idempotent)"
"$ROOT/scripts/appliance/repair-dataplane-envoy-proxy.sh" >/dev/null || true

echo "==> CONNECT ${HOST}:443 via ${DATA_IP}:80"
set +e
python3 - "$DATA_IP" "$HOST" "$OUT" <<'PY'
import socket, sys
data_ip, host, out = sys.argv[1:4]
req = f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Connection: keep-alive\r\n\r\n".encode()
s = socket.create_connection((data_ip, 80), timeout=15)
s.sendall(req)
s.settimeout(8)
chunks = []
try:
    while True:
        b = s.recv(8192)
        if not b:
            break
        chunks.append(b)
        if len(b"".join(chunks)) > 65536:
            break
except Exception as e:
  print(f"recv_end={type(e).__name__}")
raw = b"".join(chunks)
open(out, "wb").write(raw)
text = raw.decode("utf-8", "replace")
print(f"bytes={len(raw)}")
print("--- response ---")
print(text[:4000])
first = text.split("\r\n", 1)[0] if text else ""
lower = text.lower()
if "200" in first and "isolated secure session" not in lower and "goblin" not in lower:
    print("VERDICT=tunnel_allow_UNEXPECTED")
    sys.exit(2)
if "403" in first or "isolated secure session" in lower or "goblin" in lower or "busy" in lower:
    print("VERDICT=rbi_fail_closed_or_busy_OK")
    sys.exit(0)
print("VERDICT=other")
sys.exit(3)
PY
status=$?
set -e

echo "==> envoy-a recent (chatgpt/rbi/CONNECT)"
docker logs swg-project-envoy-a-1 --tail 200 2>&1 | grep -iE 'chatgpt|CONNECT|rbi|fail_open|saas|launch_page|classify|verdict|wasm' | tail -60 || true
echo "==> envoy-b recent"
docker logs swg-project-envoy-b-1 --tail 120 2>&1 | grep -iE 'chatgpt|CONNECT|rbi|fail_open|saas|launch_page' | tail -40 || true
echo "==> sidecar-a classify hits"
docker logs swg-project-sidecar-a-1 --tail 80 2>&1 | grep -iE 'chatgpt|saas_rbi|CONNECT|goblin' | tail -30 || true
exit "$status"
