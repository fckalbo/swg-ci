#!/usr/bin/env bash
# SWG-ID-04 (Keycloak LDAP token) and SWG-ID-09 (local admin fallback when LDAP unavailable).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
KEYCLOAK="${KEYCLOAK_URL:-http://127.0.0.1:8090}"
KC_USER="${KEYCLOAK_TEST_USER:-admin}"
KC_PASS="${KEYCLOAK_TEST_PASSWORD:-CHANGE_ME_LAB_PASSWORD}"
KC_REALM="${KEYCLOAK_REALM:-ai-swg}"
KC_CLIENT="${KEYCLOAK_CLIENT_ID:-admin-cli}"
LDAP_USER="${LDAP_TEST_USER:-}"
LDAP_PASS="${LDAP_TEST_PASSWORD:-}"

JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
ADMIN_JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" \
  --sub phase5-local-admin --tenant_id global --roles policy_editor,admin \
  --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1)"

ldap_json="$(curl -sf -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" "${SIDECAR}/admin/identity/ldap" 2>/dev/null || echo '{}')"
ldap_configured="$(python3 -c "import json,sys; d=json.load(sys.stdin); print('true' if d.get('configured') else 'false')" <<<"$ldap_json")"

# SWG-ID-09: local signed JWT must reach admin API even when LDAP federation is down/unconfigured.
health="$(curl -s -o /dev/null -w '%{http_code}' -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" "${SIDECAR}/admin/endpoints" 2>/dev/null || echo 0)"
if [[ "$health" == "200" ]]; then
  echo "PASS: SWG-ID-09 local admin JWT works (http=$health, ldap_configured=$ldap_configured)"
else
  echo "FAIL: SWG-ID-09 local admin JWT -> $health" >&2
  exit 1
fi

# Keycloak realm local user token (baseline identity plane).
kc_http="$(curl -s -o /tmp/swg-kc-token.json -w '%{http_code}' -X POST \
  "${KEYCLOAK}/realms/${KC_REALM}/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "username=${KC_USER}" \
  --data-urlencode "password=${KC_PASS}" \
  --data-urlencode "grant_type=password" \
  --data-urlencode "client_id=${KC_CLIENT}" 2>/dev/null || echo 0)"
if [[ "$kc_http" == "200" ]] && grep -q access_token /tmp/swg-kc-token.json 2>/dev/null; then
  echo "PASS: Keycloak realm token issued for ${KC_USER}@${KC_REALM}"
else
  echo "WARN: Keycloak local user token http=$kc_http" >&2
fi

# SWG-ID-04: requires LDAP federation + directory user.
if [[ "$ldap_configured" != "true" ]]; then
  echo "SKIP: SWG-ID-04 LDAP not configured on appliance (configure via /admin/identity/ldap)"
  exit 0
fi

if [[ -z "$LDAP_USER" || -z "$LDAP_PASS" ]]; then
  echo "SKIP: SWG-ID-04 set LDAP_TEST_USER and LDAP_TEST_PASSWORD for directory user token"
  exit 0
fi

ldap_http="$(curl -s -o /tmp/swg-ldap-token.json -w '%{http_code}' -X POST \
  "${KEYCLOAK}/realms/${KC_REALM}/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "username=${LDAP_USER}" \
  --data-urlencode "password=${LDAP_PASS}" \
  --data-urlencode "grant_type=password" \
  --data-urlencode "client_id=${KC_CLIENT}" 2>/dev/null || echo 0)"
if [[ "$ldap_http" == "200" ]] && grep -q access_token /tmp/swg-ldap-token.json 2>/dev/null; then
  echo "PASS: SWG-ID-04 LDAP user token issued (${LDAP_USER})"
else
  echo "FAIL: SWG-ID-04 LDAP user token http=$ldap_http" >&2
  head -c 200 /tmp/swg-ldap-token.json 2>/dev/null || true
  exit 1
fi
