#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
echo "== HTTP loopback :8010"
curl -sv --max-time 5 http://127.0.0.1:8010/health || true
echo
echo "== HTTP data :8010"
curl -sv --max-time 5 "http://${DATA_IP}:8010/health" || true
echo
echo "== HTTPS data :8443 cacert"
curl -sv --max-time 8 --cacert certs/ca.crt "https://${DATA_IP}:8443/health" || true
echo
echo "== docker haproxy"
docker ps | grep -i haproxy || true
echo "== haproxy logs"
docker logs --tail 40 swg-project-haproxy-1 || true
echo "== listen"
python3 - <<'PY'
import socket
for host, port in [("127.0.0.1", 8010), ("192.168.122.79", 8010), ("192.168.122.79", 8443), ("192.168.122.79", 80)]:
    s = socket.socket()
    s.settimeout(2)
    try:
        s.connect((host, port))
        print(f"open {host}:{port}")
    except Exception as e:
        print(f"closed {host}:{port} {e}")
    finally:
        s.close()
PY
