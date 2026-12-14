#!/usr/bin/env bash
# Generate allow, block, and RBI classify traffic for pilot Grafana demos (Executive Overview + SOC).
# Does not change classification logic — uses blocklist policy and live /classify scoring.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

HAPROXY_HOST="${HAPROXY_HOST:-127.0.0.1}"
HAPROXY_PORT="${HAPROXY_PORT:-80}"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
BLOCK_DOMAIN="${BLOCK_DOMAIN:-evil.demo.swg}"
ALLOW_HOST="${ALLOW_HOST:-example.com}"
# Pilot RBI: use marker URL when sidecar has PILOT_DEMO_RBI (default with DEV_MODE).
# Override with a live grey-zone URL from Admin → Test URL when available.
RBI_URL="${RBI_URL:-https://${PILOT_DEMO_RBI_MARKER:-__swg_pilot_demo_rbi__}/pilot-demo}"
LOOPS="${LOOPS:-5}"

if [[ ! -f config/jwt/private.pem ]]; then
  cp config/jwt/private.pem.example config/jwt/private.pem
  cp config/jwt/public.pem.example config/jwt/public.pem
fi

mint_jwt() {
  python3 scripts/identity/generate_jwt.py "$@" 2>/dev/null | tail -n 1
}

JWT="$(mint_jwt --sub demo-presenter --tenant_id global --roles auditor,policy_editor --audience swg-classify)"
ADMIN_JWT="$(mint_jwt --sub demo-traffic-admin --tenant_id global --roles policy_editor,superadmin)"
[[ -n "$JWT" && -n "$ADMIN_JWT" ]] || { echo "ERROR: could not mint JWT" >&2; exit 1; }

echo "==> Ensuring ${BLOCK_DOMAIN} is on the global blocklist (sidecar admin API → Sentinel Redis)"
curl -fsS -X POST "${SIDECAR_URL}/admin/blocklist/add" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  -H "Content-Type: application/json" \
  --data "{\"domain\":\"${BLOCK_DOMAIN}\"}" >/dev/null

# Verify blocklist visible to sidecar (local replica + Redis)
if ! curl -fsS -X POST "${SIDECAR_URL}/classify" \
  -H @"$(amastan_bearer_hdr "${JWT}")" \
  -H "Content-Type: application/json" \
  -d "{\"url\":\"https://${BLOCK_DOMAIN}/probe\",\"method\":\"GET\",\"jwt_token\":\"${JWT}\"}" \
  | grep -q '"verdict":"block"'; then
  echo "WARN: classify probe did not return block for ${BLOCK_DOMAIN}" >&2
fi

proxy_get() {
  local host="$1"
  local path="$2"
  curl -sS -o /dev/null -w "  HTTP %{http_code} Host=${host}\n" \
    -H "Host: ${host}" \
    -H @"$(amastan_bearer_hdr "${JWT}")" \
    "http://${HAPROXY_HOST}:${HAPROXY_PORT}${path}" \
    --max-time 30 || true
}

classify_post() {
  local url="$1"
  curl -sS -X POST "${SIDECAR_URL}/classify" \
    -H @"$(amastan_bearer_hdr "${JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"url\":\"${url}\",\"method\":\"GET\",\"jwt_token\":\"${JWT}\"}" \
    | python3 -c "import sys,json; d=json.load(sys.stdin); print('  verdict=%s score=%s' % (d.get('verdict','?'), d.get('score','?')))" 2>/dev/null \
    || echo "  (classify request failed)"
}

echo "==> Allow traffic (HAProxy → Envoy → classify) x${LOOPS}"
for i in $(seq 1 "$LOOPS"); do
  proxy_get "$ALLOW_HOST" "/demo-allow-${i}-$(date +%s)"
  sleep 1
done

echo "==> Block traffic (blocklisted Host) x${LOOPS}"
for i in $(seq 1 "$LOOPS"); do
  proxy_get "$BLOCK_DOMAIN" "/demo-block-${i}-$(date +%s)"
  sleep 1
done

echo "==> RBI probe (direct /classify — updates swg_verdicts_total; score must be 0.4–0.7)"
for i in $(seq 1 "$LOOPS"); do
  classify_post "${RBI_URL}"
  sleep 1
done

echo ""
echo "Done. Open Grafana → Executive Overview (refresh ~10s) and AI-SWG Overview."
echo "If RBI stays zero, set RBI_URL to a URL that returns verdict rbi (Admin UI → Tools → Test URL) and re-run."
