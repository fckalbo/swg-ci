#!/usr/bin/env bash
# Send HTTP traffic through HAProxy → Envoy → WASM → sidecar and verify traces in Tempo.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

HAPROXY_HOST="${HAPROXY_HOST:-127.0.0.1}"
HAPROXY_PORT="${HAPROXY_PORT:-80}"
TEMPO_URL="${TEMPO_URL:-http://127.0.0.1:3200}"
LOOKBACK_MIN="${LOOKBACK_MIN:-5}"

if [[ ! -f config/jwt/private.pem ]]; then
  cp config/jwt/private.pem.example config/jwt/private.pem
  cp config/jwt/public.pem.example config/jwt/public.pem
fi

JWT="$(python3 scripts/identity/generate_jwt.py --sub trace-pilot --tenant_id global --roles auditor --audience swg-classify 2>/dev/null | tail -n 1)"
TARGET_HOST="${TARGET_HOST:-example.com}"
TARGET_PATH="${TARGET_PATH:-/pilot-trace-test-$(date +%s)}"

# W3C trace context so Envoy ingress and sidecar /classify share one trace ID (Wasm forwards traceparent).
TRACE_ID="$(openssl rand -hex 16)"
SPAN_ID="$(openssl rand -hex 8)"
TRACEPARENT="00-${TRACE_ID}-${SPAN_ID}-01"

echo "==> JWT issued for sub=trace-pilot tenant=global"
echo "==> traceparent=${TRACEPARENT}"
echo "==> Sending GET http://${HAPROXY_HOST}:${HAPROXY_PORT}${TARGET_PATH} (Host: ${TARGET_HOST}) via HAProxy"

# Envoy WASM reads Authorization and forwards to sidecar /classify.
HTTP_CODE="$(curl -sS -o /tmp/swg_trace_body.txt -w '%{http_code}' \
  -H "Host: ${TARGET_HOST}" \
  -H "traceparent: ${TRACEPARENT}" \
  -H @"$(amastan_bearer_hdr "${JWT}")" \
  "http://${HAPROXY_HOST}:${HAPROXY_PORT}${TARGET_PATH}" \
  --max-time 30 || true)"

echo "==> HTTP status: ${HTTP_CODE}"
head -c 400 /tmp/swg_trace_body.txt 2>/dev/null || true 
echo ""

echo "==> Waiting 8s for OTel export → Tempo..."
sleep 8

SINCE_EPOCH="$(python3 -c "import time; print(int(time.time() - ${LOOKBACK_MIN} * 60))")"

echo "==> Tempo trace by ID (expect swg-envoy ingress + swg-sidecar classify_request_context)"
curl -sS "${TEMPO_URL}/api/traces/${TRACE_ID}" | python3 -c "
import sys, json
raw = sys.stdin.read()
if not raw.strip():
    print('(empty response — Tempo may still be ingesting)')
    sys.exit(0)
try:
    data = json.loads(raw)
except json.JSONDecodeError:
    print(raw[:400])
    sys.exit(0)
for b in data.get('batches', []):
    attrs = b.get('resource', {}).get('attributes', [])
    svc = next((a['value']['stringValue'] for a in attrs if a.get('key') == 'service.name'), '?')
    for ss in b.get('scopeSpans', []):
        for sp in ss.get('spans', []):
            print(f'  {svc}: {sp.get(\"name\")}')
" || true

echo ""
echo "==> Tempo search: service.name=swg-envoy (last ${LOOKBACK_MIN}m)"
SEARCH_QS="limit=5&start=${SINCE_EPOCH}"
if curl -sS "${TEMPO_URL}/api/search?tags=service.name%3Dswg-envoy&${SEARCH_QS}" 2>/dev/null | python3 -c "
import sys, json
raw = sys.stdin.read()
if not raw.strip():
    print('(empty)')
    sys.exit(0)
d = json.loads(raw)
traces = d.get('traces') or []
if not traces:
    print('(no traces in window)')
    sys.exit(0)
for t in traces[:5]:
    print(' ', t.get('traceID', t))
" 2>/dev/null; then
  :
else
  echo "(Tempo tag search unavailable — trace-by-ID above is authoritative)"
fi

echo ""
echo "==> Prometheus service graph metrics (if remote_write active)"
curl -sS "http://127.0.0.1:9090/api/v1/query?query=sum%20by%20(client%2C%20server)%20(traces_service_graph_request_total)" \
  | python3 -m json.tool 2>/dev/null | head -30 || echo "(Prometheus query skipped or empty)"

echo ""
echo "Done. Open Grafana → Explore → Tempo → Search traces for swg-envoy / swg-sidecar."
