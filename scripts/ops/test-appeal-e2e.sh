#!/usr/bin/env bash
# End-to-end block appeals: HAProxy block page → POST /appeal → admin API list.
# Prereqs: HA stack up, config/jwt keys, curl, python3 (+ PyJWT).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# Data-plane address (HAProxy :80/:443 binds only here, never loopback): env, else deploy-written file.
if [[ -z "${SWG_DATA_IP:-}" && -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  SWG_DATA_IP="$(sed -n 's/^SWG_DATA_IP=//p' "${ROOT}/config/dynamic/appliance-lan-ip.env" | tail -1 | tr -d '"'"'"' \r')"
fi
GATEWAY_URL="${GATEWAY_URL:-http://${SWG_DATA_IP:-127.0.0.1}}"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
# Block page form action uses SWG_LAB_IP from env or .env on appliance.
if [[ -z "${SWG_LAB_IP:-}" && -f "${ROOT}/.env" ]]; then
  SWG_LAB_IP="$(grep -E '^SWG_LAB_IP=' "${ROOT}/.env" | tail -1 | cut -d= -f2- | tr -d '"'"'" | tr -d ' ' || true)"
fi
SWG_LAB_IP="${SWG_LAB_IP:-192.168.122.79}"
APPEAL_FORM_BASE="${APPEAL_FORM_BASE:-http://${SWG_LAB_IP}}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
RUN_ID="${RUN_ID:-$(date +%s)}"
BLOCK_DOMAIN="${BLOCK_DOMAIN:-appeal-e2e-${RUN_ID}.test}"
TEST_URL="${TEST_URL:-http://${BLOCK_DOMAIN}/}"
USER_SUB="${USER_SUB:-appeal-e2e-user-${RUN_ID}}"

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

clear_appeal_rate_limits() {
  # Block-page tokens use sub=envoy-wasm; repeated e2e runs share one 5-minute Redis slot.
  command -v docker >/dev/null 2>&1 || return 0
  docker ps --format '{{.Names}}' | grep -q '^swg-project-redis-master-1$' || return 0
  local rp auth=()
  rp="$(docker exec swg-project-redis-master-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
  [[ -n "$rp" ]] && auth=(-a "$rp" --no-auth-warning)
  docker exec swg-project-redis-master-1 redis-cli "${auth[@]}" DEL \
    "tenant:global:appeal_limit:envoy-wasm" >/dev/null 2>&1 || true
}

if ! python3 -c "import jwt" 2>/dev/null; then
  fail "PyJWT required (pip install PyJWT cryptography)"
fi

mint() {
  python3 "$ROOT/scripts/identity/generate_jwt.py" "$@" --private_key_path "$JWT_KEY" 2>/dev/null | tail -n 1
}

USER_JWT="${USER_JWT:-$(mint --sub "${USER_SUB}" --tenant_id global --exp_minutes 120 --audience swg-classify)}"
ADMIN_JWT="${ADMIN_JWT:-$(mint --sub appeal-e2e-admin --tenant_id global --roles policy_editor,auditor --exp_minutes 120)}"
[[ -n "$USER_JWT" && -n "$ADMIN_JWT" ]] || fail "Could not mint JWTs (check $JWT_KEY)"

echo "==> Health checks"
curl -fsS "${SIDECAR_URL}/health" >/dev/null || fail "Sidecar not reachable at $SIDECAR_URL"
pass "Sidecar healthy"

echo "==> Blocklist $BLOCK_DOMAIN"
curl -fsS -X POST "${SIDECAR_URL}/admin/blocklist/add" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  -H "Content-Type: application/json" \
  --data "{\"domain\":\"${BLOCK_DOMAIN}\"}" >/dev/null
pass "Blocklist entry added"
sleep 2

echo "==> Block via gateway (Host: $BLOCK_DOMAIN)"
HTTP_CODE="000"
for attempt in 1 2 3 4 5; do
  HTTP_CODE="$(curl -sS -o /tmp/swg-appeal-e2e-block.html -w '%{http_code}' \
    -H "Host: ${BLOCK_DOMAIN}" \
    -H @"$(amastan_bearer_hdr "${USER_JWT}")" \
    "${GATEWAY_URL%/}/")"
  [[ "$HTTP_CODE" == "403" ]] && break
  sleep 2
done
[[ "$HTTP_CODE" == "403" ]] || fail "Expected 403 block from gateway, got ${HTTP_CODE}"
grep -q 'Request a review' /tmp/swg-appeal-e2e-block.html || fail "Block HTML missing appeal form"
ACTION="$(grep -oE 'action="[^"]+"' /tmp/swg-appeal-e2e-block.html | head -1 | sed 's/action="//;s/"$//')"
[[ "$ACTION" == "${APPEAL_FORM_BASE}/appeal" ]] || fail "Form action expected ${APPEAL_FORM_BASE}/appeal, got: ${ACTION:-<none>}"
pass "Block page form action=${ACTION}"

echo "==> Submit appeal (browser-style POST to gateway /appeal)"
clear_appeal_rate_limits
FORM_URL="$(grep -oE 'name="url" value="[^"]+"' /tmp/swg-appeal-e2e-block.html | head -1 | sed 's/.*value="//;s/"$//')"
[[ -n "$FORM_URL" ]] && TEST_URL="$FORM_URL"
APPEAL_TOKEN="$(grep -oE 'name="appeal_token" value="[^"]+"' /tmp/swg-appeal-e2e-block.html | head -1 | sed 's/.*value="//;s/"$//')"
CSRF_TOKEN="$(grep -oE 'name="csrf_token" value="[^"]+"' /tmp/swg-appeal-e2e-block.html | head -1 | sed 's/.*value="//;s/"$//')"
[[ -n "$APPEAL_TOKEN" && -n "$CSRF_TOKEN" ]] || fail "Block HTML missing appeal_token/csrf_token hidden fields"
ORIGIN="${APPEAL_FORM_BASE%/}"
APPEAL_POST_URL="${APPEAL_FORM_BASE%/}/appeal"
HTTP_CODE="$(curl -sS -o /tmp/swg-appeal-e2e-appeal.html -w '%{http_code}' -X POST "${APPEAL_POST_URL}" \
  -H "Origin: ${ORIGIN}" \
  -F "url=${TEST_URL}" \
  -F "reason=E2E automated appeal test" \
  -F "appeal_token=${APPEAL_TOKEN}" \
  -F "csrf_token=${CSRF_TOKEN}")"
[[ "$HTTP_CODE" == "200" ]] || fail "Appeal POST expected 200, got ${HTTP_CODE}"
grep -qi 'appeal was submitted' /tmp/swg-appeal-e2e-appeal.html || fail "Missing success HTML"
pass "Gateway POST /appeal returned success page"

echo "==> Admin API lists pending appeal"
LIST_JSON="$(curl -fsS "${SIDECAR_URL}/admin/appeals?status=pending&limit=20" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")")"
python3 -c "
import json, sys
d = json.load(sys.stdin)
url = sys.argv[1]
appeals = d.get('appeals') or []
match = [a for a in appeals if a.get('url') == url]
if not match:
    raise SystemExit(f'Appeal for {url!r} not in pending list ({len(appeals)} rows)')
a = match[0]
assert a.get('status') == 'pending', a
assert a.get('reason'), 'missing reason'
print('appeal_id=', a.get('appeal_id'), 'wildcard=', a.get('wildcard_pattern'))
" <<<"$LIST_JSON" "$TEST_URL"
pass "Appeal visible in GET /admin/appeals"

echo ""
echo "All appeal E2E checks passed."
echo "  Block domain: $BLOCK_DOMAIN"
echo "  Test URL:     $TEST_URL"
echo "  Artifacts:    /tmp/swg-appeal-e2e-block.html, /tmp/swg-appeal-e2e-appeal.html"
