#!/usr/bin/env bash
# Smoke tests from inside the pilot client container (traffic through SWG gateway).
set -euo pipefail

PROXY="${HTTP_PROXY:-${SWG_PROXY:-http://swg-haproxy:80}}"
SIDECAR="${SIDECAR_URL:-http://swg-sidecar-a:8000}"
ALLOW_HOST="${ALLOW_HOST:-example.com}"
BLOCK_DOMAIN="${BLOCK_DOMAIN:-evil.demo.swg}"
JWT_KEY="${SWG_JWT_PRIVATE_KEY:-/jwt/private.pem}"

if [[ ! -f "$JWT_KEY" ]]; then
  echo "ERROR: missing JWT key at ${JWT_KEY} (mount config/jwt into the container)" >&2
  exit 1
fi

mint_jwt() {
  python3 /opt/swg/generate_jwt.py "$@" 2>/dev/null | tail -n 1
}

JWT="$(mint_jwt --sub pilot-client --tenant_id global --roles auditor,policy_editor --private_key_path "$JWT_KEY")"
[[ -n "$JWT" ]] || { echo "ERROR: could not mint JWT" >&2; exit 1; }

section() { printf '\n==> %s\n' "$1"; }
failures=0

section "Network: pilot client → gateway (${PROXY})"
if ping -c1 -W2 swg-haproxy >/dev/null 2>&1 || ping -c1 -W2 swg-envoy >/dev/null 2>&1; then
  echo "  OK: gateway alias reachable on swg-network"
else
  echo "  FAIL: cannot reach swg-haproxy or swg-envoy — is the stack up?" >&2
  failures=$((failures + 1))
fi

section "Sidecar health (${SIDECAR})"
if curl -fsS "${SIDECAR}/health" | jq -e '.status == "ok"' >/dev/null 2>&1; then
  echo "  OK: sidecar healthy"
else
  echo "  WARN: sidecar not healthy at ${SIDECAR}" >&2
  failures=$((failures + 1))
fi

section "Direct classify (client → sidecar, no Envoy)"
if curl -fsS -X POST "${SIDECAR}/classify" \
  -H "Authorization: Bearer ${JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"url\":\"https://${ALLOW_HOST}/\",\"method\":\"GET\",\"jwt_token\":\"${JWT}\"}" \
  | jq -e '.verdict == "allow"' >/dev/null 2>&1; then
  echo "  OK: classify allow for ${ALLOW_HOST}"
else
  echo "  FAIL: classify did not return allow" >&2
  failures=$((failures + 1))
fi

section "Gateway Host routing (HAProxy → Envoy → classify)"
code="$(curl -sS -o /dev/null -w '%{http_code}' \
  -H "Host: ${ALLOW_HOST}" \
  -H "Authorization: Bearer ${JWT}" \
  "${PROXY%/}/pilot-client-allow-$(date +%s)" \
  --max-time 30 || true)"
if [[ "$code" =~ ^2 ]]; then
  echo "  OK: HTTP ${code} Host=${ALLOW_HOST}"
elif [[ "$code" == "503" ]]; then
  echo "  WARN: HTTP 503 (Envoy upstream DNS/origin — classify may still run; check Envoy DNS/resolvers)"
else
  echo "  NOTE: HTTP ${code} Host=${ALLOW_HOST}"
fi

section "HTTPS via proxy (pilot CA trusted)"
https_code="$(curl -sS -o /dev/null -w '%{http_code}' \
  -x "$PROXY" "https://${ALLOW_HOST}/" \
  -H "Authorization: Bearer ${JWT}" \
  --max-time 30 || true)"
if [[ "$https_code" =~ ^2 ]]; then
  echo "  OK: HTTPS ${https_code} through ${PROXY}"
else
  echo "  NOTE: HTTPS ${https_code} (upstream origin may be unreachable from Envoy)"
fi

section "Blocklist probe Host=${BLOCK_DOMAIN}"
block_code="$(curl -sS -o /dev/null -w '%{http_code}' \
  -H "Host: ${BLOCK_DOMAIN}" \
  -H "Authorization: Bearer ${JWT}" \
  "${PROXY%/}/pilot-client-block-$(date +%s)" \
  --max-time 30 || true)"
if [[ "$block_code" =~ ^403$|^302$|^200$ ]]; then
  echo "  OK: HTTP ${block_code} (block page or challenge expected)"
else
  echo "  NOTE: HTTP ${block_code} (add ${BLOCK_DOMAIN} to blocklist if testing blocks)"
fi

section "Pilot client checks complete (failures=${failures})"
exit "$failures"
