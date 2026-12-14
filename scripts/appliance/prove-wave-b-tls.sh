#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
echo "== HTTP :8010"
curl -sf --max-time 5 "http://127.0.0.1:8010/health"
echo
curl -sf --max-time 5 "http://${DATA_IP}:8010/health"
echo
echo "== HTTPS :8443"
curl -sf --max-time 8 --cacert certs/ca.crt "https://${DATA_IP}:8443/health"
echo
echo "== proxy :80"
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 -x "http://${DATA_IP}:80" http://example.com/)"
echo "proxy_http=$code"
echo "== haproxy envoy lines"
docker logs --tail 20 swg-project-haproxy-1 2>&1 | grep -E 'be_envoy|fe_sidecar' | tail -10
echo "== 443 listen"
python3 - <<'PY'
import socket
s=socket.socket(); s.settimeout(2)
try:
    s.connect(("192.168.122.79",443)); print("open 443")
except Exception as e:
    print("443", e)
finally:
    s.close()
PY
