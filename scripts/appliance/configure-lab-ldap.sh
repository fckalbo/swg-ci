#!/usr/bin/env bash
# Idempotent lab AD LDAP federation for Keycloak (SWG-ID-04 prerequisite).
# Lab default is plaintext ldap:// — production must use LDAPS/StartTLS
# (see docs/deploy/directory-ldap-ldaps.md). Does not replace SSO/MFA.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
# Override with ldaps://dc:636 for production-shaped labs.
LDAP_URL="${LAB_LDAP_URL:-ldap://192.168.122.20:389}"
LDAP_BIND_DN="${LAB_LDAP_BIND_DN:-CN=Administrator,CN=Users,DC=corp,DC=amastan,DC=local}"
LDAP_BIND_PW="${LAB_LDAP_BIND_PASSWORD:-CHANGE_ME_LAB_PASSWORD}"
LDAP_USERS_DN="${LAB_LDAP_USERS_DN:-OU=Users,OU=Amastan-Lab,DC=corp,DC=amastan,DC=local}"
LDAP_USER_CLASS="${LAB_LDAP_USER_CLASS:-user}"
LDAP_USER_ATTR="${LAB_LDAP_USERNAME_ATTR:-sAMAccountName}"

JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
ADMIN_JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" \
  --sub lab-ldap-setup --tenant_id global --roles admin \
  --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1)"
[[ -n "$ADMIN_JWT" ]] || { echo "FAIL: could not mint admin JWT" >&2; exit 1; }

test_body="$(python3 - <<PY
import json
print(json.dumps({
  "connection_url": "$LDAP_URL",
  "bind_dn": "$LDAP_BIND_DN",
  "bind_password": "$LDAP_BIND_PW",
  "users_dn": "$LDAP_USERS_DN",
  "user_object_class": "$LDAP_USER_CLASS",
  "use_start_tls": False,
}))
PY
)"

test_resp="$(curl -sf -X POST "${SIDECAR}/admin/identity/ldap/test" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" -H "Content-Type: application/json" \
  -d "$test_body")" || { echo "FAIL: LDAP test request failed" >&2; exit 1; }

echo "$test_resp" | grep -qE '"ok"[[:space:]]*:[[:space:]]*true' || {
  echo "FAIL: LDAP test failed: $test_resp" >&2
  exit 1
}
echo "PASS: LDAP test bind/search ok"

save_body="$(python3 - <<PY
import json
print(json.dumps({
  "connection_url": "$LDAP_URL",
  "bind_dn": "$LDAP_BIND_DN",
  "bind_password": "$LDAP_BIND_PW",
  "users_dn": "$LDAP_USERS_DN",
  "user_object_class": "$LDAP_USER_CLASS",
  "username_ldap_attribute": "$LDAP_USER_ATTR",
  "use_start_tls": False,
}))
PY
)"

save_resp="$(curl -sf -X POST "${SIDECAR}/admin/identity/ldap" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" -H "Content-Type: application/json" \
  -d "$save_body")" || { echo "FAIL: LDAP save failed" >&2; exit 1; }

echo "$save_resp" | grep -qE '"status"[[:space:]]*:[[:space:]]*"saved"' || {
  echo "FAIL: LDAP save unexpected: $save_resp" >&2
  exit 1
}
echo "PASS: LDAP federation saved (realm ai-swg)"
