#!/usr/bin/env bash
# ForceCommand-safe: PR19b Directory deepen — login smoke + LDAPS docs.
# Honesty: does NOT replace SSO/MFA; not CRM.
# Without LDAP_TEST_* → explicit SKIP (not silent PASS / not "login verified").
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
BANNED='SSO replaced|MFA replaced|replaces SSO|replaces MFA|Fully secure|CRM on appliance|login verified without smoke'
OUT_DIR="${PR19B_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr19b-${STAMP}.md"
mkdir -p "${OUT_DIR}"

LOGIN_SMOKE_RESULT="SKIP"
LOGIN_SMOKE_DETAIL="LDAP_TEST_USER/PASSWORD unset"

echo "==> LDAPS deploy doc present"
[[ -f docs/deploy/directory-ldap-ldaps.md ]] || {
  echo "FAIL: missing docs/deploy/directory-ldap-ldaps.md"
  exit 1
}
grep -qi 'LDAPS' docs/deploy/directory-ldap-ldaps.md
grep -qi 'plaintext ldap' docs/deploy/directory-ldap-ldaps.md || grep -qi 'ldap://' docs/deploy/directory-ldap-ldaps.md
grep -Eqi 'does not replace|Does not replace' docs/deploy/directory-ldap-ldaps.md
echo "PASS: LDAPS deploy doc"

echo "==> show identity ldap (tls + login_smoke fields)"
python3 ./scripts/ops/swg-admin.py show identity ldap | tee /tmp/pr19b-ldap.json
grep -Eqi "${BANNED}" /tmp/pr19b-ldap.json && { echo "FAIL: banned honesty"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr19b-ldap.json"))
assert d.get("honesty"), d
assert d.get("claims", {}).get("replaces_sso") is False
assert d.get("claims", {}).get("replaces_mfa") is False
assert d.get("claims", {}).get("crm") is False
tls=d.get("tls") or {}
assert tls.get("scheme") in ("ldap", "ldaps", "unknown"), tls
assert "honesty" in tls and ("LDAPS" in tls["honesty"] or "ldaps" in tls["honesty"].lower() or "ldap://" in tls["honesty"])
assert "login_smoke_honesty" in d or "last_login_smoke" in d
print("OK: tls.scheme=%s lab_plaintext=%s" % (tls.get("scheme"), tls.get("lab_plaintext")))
PY

LDAP_USER="${LDAP_TEST_USER:-}"
LDAP_PASS="${LDAP_TEST_PASSWORD:-}"
configured="$(python3 -c 'import json; print("true" if json.load(open("/tmp/pr19b-ldap.json")).get("configured") else "false")')"

if [[ -z "$LDAP_USER" || -z "$LDAP_PASS" ]]; then
  echo "SKIP: directory login smoke (LDAP_TEST_USER and/or LDAP_TEST_PASSWORD unset)"
  echo "NOTE: federation wiring may still be OK — login end-to-end is NOT verified."
  LOGIN_SMOKE_RESULT="SKIP"
  LOGIN_SMOKE_DETAIL="LDAP_TEST_* unset — not silent PASS"
elif [[ "$configured" != "true" ]]; then
  echo "SKIP: directory login smoke (LDAP federation not configured)"
  LOGIN_SMOKE_RESULT="SKIP"
  LOGIN_SMOKE_DETAIL="federation not configured"
else
  echo "==> configure identity login-smoke (LDAP_TEST_USER=${LDAP_USER})"
  LDAP_TEST_USER="${LDAP_USER}" LDAP_TEST_PASSWORD="${LDAP_PASS}" \
    python3 ./scripts/ops/swg-admin.py configure identity login-smoke \
    | tee /tmp/pr19b-login-smoke.json
  grep -Eqi "${BANNED}" /tmp/pr19b-login-smoke.json && { echo "FAIL: banned honesty"; exit 1; }
  python3 - <<'PY'
import json
d=json.load(open("/tmp/pr19b-login-smoke.json"))
assert d.get("claims", {}).get("replaces_sso") is False
assert d.get("claims", {}).get("replaces_mfa") is False
assert d.get("honesty"), d
assert d.get("ok") is True, d
assert d.get("status") == "ok", d
print("OK: login-smoke ok username present=%s" % bool((d.get("last_login_smoke") or {}).get("username")))
PY
  LOGIN_SMOKE_RESULT="PASS"
  LOGIN_SMOKE_DETAIL="directory_login_ok"
fi

# Refuse silent "login verified" language in artifact path
[[ "$LOGIN_SMOKE_RESULT" == "SKIP" ]] && \
  echo "FACT login_smoke=SKIP (explicit — not claiming login verified)"

{
  echo "# PR19b Directory login deepen — ${STAMP}"
  echo
  echo "- LDAPS deploy doc: docs/deploy/directory-ldap-ldaps.md"
  echo "- tls.scheme: \`$(python3 -c 'import json; print((json.load(open("/tmp/pr19b-ldap.json")).get("tls") or {}).get("scheme"))')\`"
  echo "- lab_plaintext: \`$(python3 -c 'import json; print((json.load(open("/tmp/pr19b-ldap.json")).get("tls") or {}).get("lab_plaintext"))')\`"
  echo "- login_smoke: **${LOGIN_SMOKE_RESULT}** — ${LOGIN_SMOKE_DETAIL}"
  echo "- honesty: does not replace SSO/MFA; not CRM; SKIP ≠ silent PASS"
} > "${ARTIFACT}"

echo "FACT artifact=${ARTIFACT}"
echo "PASS verify-pr19b-directory-login (login_smoke=${LOGIN_SMOKE_RESULT})"
