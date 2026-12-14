#!/usr/bin/env bash
# ForceCommand-safe: why LAN :80 returns empty reply.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
echo "STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "== soak-hold"
if [[ -f benchmark-results/gate-c/soak-hold ]]; then
  echo "FACT soak_hold=$(cat benchmark-results/gate-c/soak-hold)"
else
  echo "FACT soak_hold=absent"
fi
echo "== docker"
docker ps --format '{{.Names}} {{.Status}}' | grep -E 'haproxy|envoy-[ab]|sidecar-a' || true
echo "== envoy /ready"
curl -sS --max-time 5 -o /tmp/envoy-a-ready.txt -w 'FACT envoy_a_ready_http=%{http_code}\n' http://127.0.0.1:9901/ready || echo 'FACT envoy_a_ready_http=000'
curl -sS --max-time 5 -o /tmp/envoy-b-ready.txt -w 'FACT envoy_b_ready_http=%{http_code}\n' http://127.0.0.1:9902/ready || echo 'FACT envoy_b_ready_http=000'
echo "== envoy tcp :80 bind"
for c in swg-project-envoy-a-1 swg-project-envoy-b-1; do
  if docker exec "$c" awk '$2 ~ /:0050$/ && $4 == "0A" {found=1} END{exit !found}' /proc/net/tcp 2>/dev/null; then
    echo "FACT ${c}_port80=bound"
  else
    echo "FACT ${c}_port80=NOT_BOUND"
  fi
done
echo "== curl loopback :80"
curl -sS -D - -o /tmp/ex-loop.body -w 'FACT loop_http=%{http_code} err=%{errormsg}\n' --max-time 8 -x http://127.0.0.1:80 http://example.com/ | head -20 || true
echo "== curl LAN :80"
curl -sS -D - -o /tmp/ex-lan.body -w 'FACT lan_http=%{http_code} err=%{errormsg}\n' --max-time 8 -x http://192.168.122.79:80 http://example.com/ | head -20 || true
echo "== haproxy logs"
docker logs --tail 20 swg-project-haproxy-1 2>&1 | tail -20
echo "== envoy-a logs"
docker logs --tail 15 swg-project-envoy-a-1 2>&1 | tail -15
echo "DIAGNOSE_EMPTY_PROXY_DONE"
