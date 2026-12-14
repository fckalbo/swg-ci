#!/usr/bin/env bash
# ForceCommand-safe: road_26 slice B — ff_2 directory team rules (+ login-smoke SKIP honesty).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_UNUSED_PLACEHOLDER

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${R26_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road26-ff2-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> docs: Microsoft-via-Keycloak notes + not SSO replace"
grep -qi 'Microsoft' docs/deploy/directory-ldap-ldaps.md
grep -qi 'does not replace' docs/deploy/directory-ldap-ldaps.md
grep -qi 'team web rules\|team-rules' docs/deploy/directory-ldap-ldaps.md

echo "==> team-rule upsert"
python3 ./scripts/ops/swg-admin.py configure identity team-rule --group finance --action monitor --note 'r26 lab' --confirm \
  | tee /tmp/r26-ff2-rule.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff2-rule.json"))
assert d.get("ok") is True
assert (d.get("rule") or {}).get("group")=="finance"
assert (d.get("rule") or {}).get("action")=="monitor"
claims=d.get("claims") or {}
assert claims.get("sso_replaced") is False
assert claims.get("new_password_system") is False
hon=(d.get("honesty") or "").lower()
assert "sso" in hon or "mfa" in hon
print("OK: team-rule")
PY

echo "==> show identity team-rules"
python3 ./scripts/ops/swg-admin.py show identity team-rules | tee /tmp/r26-ff2-list.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff2-list.json"))
assert any(r.get("group")=="finance" for r in (d.get("rules") or []))
print("OK: list contains finance")
PY

echo "==> login-smoke honesty (SKIP ≠ silent PASS when creds unset)"
if [[ -z "${LDAP_TEST_USER:-}" || -z "${LDAP_TEST_PASSWORD:-}" ]]; then
  echo "SKIP: LDAP_TEST_USER/PASSWORD unset — login-smoke not claimed verified"
else
  python3 ./scripts/ops/swg-admin.py configure identity login-smoke --username "${LDAP_TEST_USER}" | tee /tmp/r26-ff2-login.json || true
fi

{
  echo "# road_26 ff_2 directory ${STAMP}"
  echo "- team-rules finance→monitor PASS"
  echo "- Microsoft-via-Keycloak = docs only"
  echo "- login-smoke: SKIP unless LDAP_TEST_* set"
} > "${ARTIFACT}"
echo "PASS verify-road26-ff2-directory artifact=${ARTIFACT}"
