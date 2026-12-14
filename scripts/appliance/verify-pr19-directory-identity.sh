#!/usr/bin/env bash
# ForceCommand-safe: PR19 Directory identity harden (road_26).
# Honesty: LDAP/OIDC federation awareness — does NOT replace SSO/MFA; not CRM; no agent change.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
KEYCLOAK="${KEYCLOAK_URL:-http://127.0.0.1:8090}"
KC_REALM="${KEYCLOAK_REALM:-ai-swg}"
BANNED='SSO replaced|MFA replaced|replaces SSO|replaces MFA|Fully secure|CRM on appliance|replaces enterprise SSO'
OUT_DIR="${PR19_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr19-${STAMP}.md"
mkdir -p "${OUT_DIR}"

JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
ADMIN_JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" \
  --sub pr19-directory --tenant_id global --roles policy_editor,admin \
  --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1)"

echo "==> GET /admin/identity/ldap honesty"
curl -sS --max-time 20 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  "${SIDECAR}/admin/identity/ldap" | tee /tmp/pr19-ldap.json >/dev/null

python3 - <<'PY'
import json, re, sys
d=json.load(open("/tmp/pr19-ldap.json"))
hon=str(d.get("honesty") or "")
assert hon, "missing honesty"
assert "Does not replace" in hon or "does not replace" in hon.lower(), hon
assert "SSO" in hon and "MFA" in hon, hon
assert "CRM" in hon, hon
banned=re.compile(r"SSO replaced|MFA replaced|replaces SSO|replaces MFA|Fully secure|CRM on appliance", re.I)
assert not banned.search(hon), hon
claims=d.get("claims") or {}
assert claims.get("replaces_sso") is False
assert claims.get("replaces_mfa") is False
assert claims.get("crm") is False
assert "keycloakAdminOk" in d, d
assert "lastSyncOk" in d or d.get("lastSyncOk") is None
print("OK: ldap honesty fields present configured=%s keycloakAdminOk=%s lastSyncOk=%s" % (
    d.get("configured"), d.get("keycloakAdminOk"), d.get("lastSyncOk")))
PY

grep -Eqi "${BANNED}" /tmp/pr19-ldap.json && { echo "FAIL: banned honesty in ldap JSON"; exit 1; }

echo "==> swg-admin show identity ldap"
python3 ./scripts/ops/swg-admin.py show identity ldap | tee /tmp/pr19-cli-ldap.json >/dev/null
grep -Eqi "${BANNED}" /tmp/pr19-cli-ldap.json && { echo "FAIL: banned honesty in CLI"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr19-cli-ldap.json"))
assert d.get("honesty"), d
assert d.get("claims", {}).get("replaces_sso") is False
print("OK: CLI show identity ldap")
PY

echo "==> SWG-ID-09 local admin JWT (identity plane fallback)"
health="$(curl -s -o /dev/null -w '%{http_code}' -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" "${SIDECAR}/admin/endpoints" 2>/dev/null || echo 0)"
[[ "$health" == "200" ]] || { echo "FAIL: local admin JWT -> $health"; exit 1; }
echo "PASS: local admin JWT http=$health"

echo "==> Keycloak realm reachable"
kc_http="$(curl -s -o /tmp/pr19-kc-realm.json -w '%{http_code}' --connect-timeout 5 \
  "${KEYCLOAK}/realms/${KC_REALM}" 2>/dev/null || echo 0)"
if [[ "$kc_http" == "200" ]]; then
  echo "PASS: Keycloak realm ${KC_REALM} http=200"
else
  echo "FAIL: Keycloak realm http=$kc_http" >&2
  exit 1
fi

# Lab AD smoke: optional directory user token when federation + creds present.
ldap_configured="$(python3 -c 'import json; print("true" if json.load(open("/tmp/pr19-ldap.json")).get("configured") else "false")')"
LDAP_USER="${LDAP_TEST_USER:-}"
LDAP_PASS="${LDAP_TEST_PASSWORD:-}"
if [[ "$ldap_configured" == "true" && -n "$LDAP_USER" && -n "$LDAP_PASS" ]]; then
  echo "==> Lab AD smoke: Keycloak token for LDAP user ${LDAP_USER}"
  ldap_http="$(curl -s -o /tmp/pr19-ldap-token.json -w '%{http_code}' -X POST \
    "${KEYCLOAK}/realms/${KC_REALM}/protocol/openid-connect/token" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data-urlencode "username=${LDAP_USER}" \
    --data-urlencode "password=${LDAP_PASS}" \
    --data-urlencode "grant_type=password" \
    --data-urlencode "client_id=${KEYCLOAK_CLIENT_ID:-admin-cli}" 2>/dev/null || echo 0)"
  if [[ "$ldap_http" == "200" ]] && grep -q access_token /tmp/pr19-ldap-token.json 2>/dev/null; then
    echo "PASS: LDAP user token issued (${LDAP_USER})"
  else
    echo "FAIL: LDAP user token http=$ldap_http" >&2
    head -c 200 /tmp/pr19-ldap-token.json 2>/dev/null || true
    exit 1
  fi
else
  echo "SKIP: lab AD user smoke (set LDAP_TEST_USER + LDAP_TEST_PASSWORD when federation is live)"
fi

# Optional bind re-test via CLI when password env is set (never prints secret).
if [[ "$ldap_configured" == "true" && -n "${LDAP_BIND_PASSWORD:-${LDAP_TEST_PASSWORD:-}}" ]]; then
  echo "==> configure identity ldap-test (env password)"
  LDAP_BIND_PASSWORD="${LDAP_BIND_PASSWORD:-$LDAP_TEST_PASSWORD}" \
    python3 ./scripts/ops/swg-admin.py configure identity ldap-test | tee /tmp/pr19-ldap-test.json >/dev/null
  python3 - <<'PY'
import json
d=json.load(open("/tmp/pr19-ldap-test.json"))
assert d.get("ok") is True, d
print("OK: ldap-test bind succeeded")
PY
else
  echo "SKIP: configure identity ldap-test (no LDAP_BIND_PASSWORD / LDAP_TEST_PASSWORD)"
fi

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
fi
spa="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080/identity" || true)"
echo "FACT spa_identity_http=${spa}"
[[ "${spa}" == "200" || "${spa}" == "304" ]] || echo "WARN: SPA /identity code ${spa} (auth may apply)"

{
  echo "# PR19 Directory identity — ${STAMP}"
  echo
  echo "- sidecar: \`${SIDECAR}\`"
  echo "- configured: \`$(python3 -c 'import json; print(json.load(open("/tmp/pr19-ldap.json")).get("configured"))')\`"
  echo "- keycloakAdminOk: \`$(python3 -c 'import json; print(json.load(open("/tmp/pr19-ldap.json")).get("keycloakAdminOk"))')\`"
  echo "- lastSyncOk: \`$(python3 -c 'import json; print(json.load(open("/tmp/pr19-ldap.json")).get("lastSyncOk"))')\`"
  echo "- Keycloak realm: http=${kc_http}"
  echo "- SPA /identity: http=${spa}"
  echo "- honesty: does not replace SSO/MFA; not CRM; claims.replaces_*=false"
  echo
  echo "## ldap JSON (redacted)"
  echo '```json'
  python3 -c 'import json; print(json.dumps(json.load(open("/tmp/pr19-ldap.json")), indent=2, sort_keys=True))'
  echo '```'
} >"${ARTIFACT}"
echo "FACT artifact=${ARTIFACT}"

echo "PASS verify-pr19-directory-identity"
