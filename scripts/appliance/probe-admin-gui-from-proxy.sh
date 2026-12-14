#!/usr/bin/env bash
# ForceCommand-safe: why WIN11 Admin UI login at :8080 returns 403.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
MGMT="${SWG_MGMT_IP:-192.168.122.78}"
DATA="${SWG_DATA_IP:-192.168.122.79}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
CA="${ROOT}/certs/ca.crt"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
CLASSIFY_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub admin-gui-probe --tenant_id global --roles classify \
  --audience swg-classify --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"

echo "STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "FACT mgmt=${MGMT} data=${DATA}"

echo "== plane isolation"
docker exec swg-project-redis-master-1 sh -c 'REDIS_PASS="$(printenv REDIS_PASSWORD 2>/dev/null || true)"; true' >/dev/null
REDIS_PASS="$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
AUTH=()
if [[ -n "${REDIS_PASS}" ]]; then AUTH=(-a "$REDIS_PASS" --no-auth-warning); fi
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" GET swg:plane_isolation | head -c 800
echo
echo "== client gateway profile"
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" GET swg:client_gateway_profile | head -c 800
echo
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" GET swg:client_gateway:global | head -c 800
echo

echo "== GET login page direct vs proxy"
curl -sS -o /dev/null -w 'FACT get_login_direct=%{http_code} time=%{time_total}\n' --max-time 10 "http://${MGMT}:8080/login" || echo 'FACT get_login_direct=fail'
curl -sS -o /dev/null -w 'FACT get_login_via_proxy=%{http_code} time=%{time_total}\n' --max-time 15 -x "http://${DATA}:80" "http://${MGMT}:8080/login" || echo 'FACT get_login_via_proxy=fail'

echo "== POST login wrong-password direct vs proxy"
direct_code="$(curl -sS -o /tmp/swg-admin-login-direct.body -w '%{http_code}' --max-time 15 \
  -X POST "http://${MGMT}:8080/api/auth/login" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"wrong-probe"}' || echo 000)"
echo "FACT post_login_direct=${direct_code} body=$(tr '\n' ' ' < /tmp/swg-admin-login-direct.body | cut -c1-180)"

proxy_code="$(curl -sS -o /tmp/swg-admin-login-proxy.body -D /tmp/swg-admin-login-proxy.hdr -w '%{http_code}' --max-time 20 \
  -x "http://${DATA}:80" -X POST "http://${MGMT}:8080/api/auth/login" \
  -H 'Content-Type: application/json' -H 'Origin: http://192.168.122.78:8080' \
  -d '{"username":"admin","password":"wrong-probe"}' || echo 000)"
echo "FACT post_login_via_proxy=${proxy_code} body=$(tr '\n' ' ' < /tmp/swg-admin-login-proxy.body | cut -c1-220)"
head -20 /tmp/swg-admin-login-proxy.hdr | tr -d '\r' | sed 's/^/HDR /'

echo "== classify mgmt admin-ui"
if [[ -n "${CLASSIFY_JWT}" ]]; then
  for method in GET POST CONNECT; do
    curl -sS --max-time 15 -X POST "${SIDECAR}/classify" \
      -H @"$(amastan_bearer_hdr "${CLASSIFY_JWT}")" -H "Content-Type: application/json" \
      -d "{\"url\":\"http://${MGMT}:8080/api/auth/login\",\"method\":\"${method}\",\"jwt_token\":\"${CLASSIFY_JWT}\",\"channel\":\"web\"}" \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); print("FACT classify method=%s verdict=%s reason=%s score=%s" % (sys.argv[1], d.get("verdict"), d.get("reason"), d.get("score")))' "${method}" \
      || echo "FACT classify method=${method} fail"
  done
fi

echo "== envoy logs 8080/login"
docker logs --tail 2500 swg-project-envoy-a-1 2>&1 | grep -E '192.168.122.78|8080|auth/login|plane_isolation' | tail -25 || true
echo "== sidecar-a login attempts"
docker logs --tail 400 swg-project-sidecar-a-1 2>&1 | grep -Ei 'login|403|BrandLookalike|plane_isolation' | tail -20 || true
echo "ADMIN_GUI_PROBE_DONE"
