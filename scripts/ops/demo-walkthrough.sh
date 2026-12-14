#!/usr/bin/env bash
# Demo walkthrough for AI-SWG HA stack (docker-compose.yml --profile ha).
# Prerequisites: Docker, curl, python3 (+ PyJWT for scripts/identity/generate_jwt.py), compose v2.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PROJECT="${COMPOSE_PROJECT_NAME:-$(basename "$ROOT")}"
COMPOSE=(docker compose -p "$PROJECT" -f docker-compose.yml --profile ha)
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
HAPROXY_URL="${HAPROXY_URL:-http://127.0.0.1:80}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
BLOCK_DOMAIN="${BLOCK_DOMAIN:-blocked-demo.com}"

section() {
  printf '\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n'
  printf '%s\n' "$1"
  printf '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n'
}

section "1) Bring up the HA stack"
"${COMPOSE[@]}" up -d
section "2) Refresh Promtail (pick up config/promtail/promtail-config.yaml)"
"${COMPOSE[@]}" up -d --force-recreate promtail

section "3) Issue JWTs (user + admin with policy_editor for blocklist + appeal approve)"
if ! python3 -c "import jwt" 2>/dev/null; then
  echo "ERROR: PyJWT required. Try: pip install PyJWT cryptography" >&2
  exit 1
fi
USER_JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub demo-user --tenant_id global --exp_minutes 120 --private_key_path "$JWT_KEY" 2>/dev/null | tail -n 1)"
ADMIN_JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub demo-admin --tenant_id global --roles policy_editor,auditor --exp_minutes 120 --private_key_path "$JWT_KEY" 2>/dev/null | tail -n 1)"
if [[ -z "$USER_JWT" || -z "$ADMIN_JWT" ]]; then
  echo "ERROR: Failed to mint JWTs (check $JWT_KEY)." >&2
  exit 1
fi
echo "User JWT (first 24 chars): ${USER_JWT:0:24}..."
echo "Admin JWT (first 24 chars): ${ADMIN_JWT:0:24}..."

section "4) Add blocklist entry ($BLOCK_DOMAIN)"
curl -fsS -X POST "$SIDECAR_URL/admin/blocklist/add" \
  -H @"$(amastan_bearer_hdr "$ADMIN_JWT")" \
  -H "Content-Type: application/json" \
  --data "{\"domain\":\"$BLOCK_DOMAIN\"}" | python3 -m json.tool || true
echo "Blocklist add sent."

section "5) Classify through HAProxy :80 (Host: $BLOCK_DOMAIN) — expect 403 + block HTML"
HTTP_CODE="$(curl -sS -o /tmp/swg-demo-block.html -w '%{http_code}' \
  -H "Host: $BLOCK_DOMAIN" \
  -H @"$(amastan_bearer_hdr "$USER_JWT")" \
  "$HAPROXY_URL/" || true)"
echo "HTTP status: $HTTP_CODE"
if [[ "$HTTP_CODE" != "403" ]]; then
  echo "WARN: expected HTTP 403 from WASM block path; got $HTTP_CODE (is HAProxy reachable on $HAPROXY_URL?)." >&2
fi
if grep -qiE 'block|malicious|security' /tmp/swg-demo-block.html 2>/dev/null; then
  echo "Block page body looks plausible (saved /tmp/swg-demo-block.html)."
else
  echo "WARN: block HTML may be unexpected; inspect /tmp/swg-demo-block.html" >&2
  head -c 400 /tmp/swg-demo-block.html || true
  echo
fi

section "6) Submit appeal via gateway (POST ${HAPROXY_URL}/appeal, form-encoded)"
curl -fsS -X POST "${HAPROXY_URL%/}/appeal" \
  -F "url=https://$BLOCK_DOMAIN/demo-path" \
  -F "reason=Demo appeal after scripted block." \
  -F "jwt_token=$USER_JWT" \
  -o /tmp/swg-demo-appeal-response.html
echo "Appeal POST via HAProxy completed (HTML saved to /tmp/swg-demo-appeal-response.html)."
echo "Direct sidecar fallback: curl -X POST $SIDECAR_URL/appeal ..."

section "7) Fetch pending appeal id + approve via admin API"
LIST_JSON="$(curl -fsS "$SIDECAR_URL/admin/appeals?status=pending" -H @"$(amastan_bearer_hdr "$ADMIN_JWT")")"
APPEAL_ID="$(python3 -c "import json,sys; d=json.load(sys.stdin); a=d.get('appeals') or []; print(a[0]['appeal_id'] if a else '')" <<<"$LIST_JSON")"
if [[ -z "$APPEAL_ID" ]]; then
  echo "ERROR: No pending appeal found. Raw list: $LIST_JSON" >&2
  exit 1
fi
echo "Appeal id: $APPEAL_ID"
curl -fsS -X POST "$SIDECAR_URL/admin/appeals/approve" \
  -H @"$(amastan_bearer_hdr "$ADMIN_JWT")" \
  -H "Content-Type: application/json" \
  --data "{\"appeal_id\":\"$APPEAL_ID\"}" | python3 -m json.tool

section "8) Logs sanity (optional)"
echo "After ~60s, open Monitor → Logs and pick swg-redis, swg-keycloak, or swg-triton (use a 15m–24h window)."
echo "Quiet services (e.g. Redis) may show no lines in a short window; try a longer range or: redis-cli PING inside the container."
echo "Promtail ships only HA stack containers (see config/promtail/promtail-config.yaml)."

section "Narrative recap"
cat <<'EOF'
You started the HA compose stack and recreated Promtail so it only ships logs for AI-SWG
containers (Redis, Keycloak, Triton, etc.) into Loki.

You minted two RS256 JWTs: an end-user token and an admin token with policy_editor (plus
auditor for appeal listing).

You blocklisted blocked-demo.com, then sent an HTTP GET through HAProxy to "/" with
Host: blocked-demo.com and the user JWT in Authorization. Envoy WASM called /classify and
returned 403 with block HTML.

You submitted a browser-style appeal to POST /appeal, then listed pending appeals and
approved the newest one via POST /admin/appeals/approve, which promotes the suggested
wildcard into active wildcards per product rules.

Next: open the admin UI Traffic page after generating traffic to see Mongo-backed rows;
use Monitor → Logs for Loki-backed container logs.
EOF

echo ""
echo "Demo walkthrough finished OK."
