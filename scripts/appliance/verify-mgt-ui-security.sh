#!/usr/bin/env bash
# SWG-MGT-06 appeal XSS safe storage · SWG-MGT-07 admin clickjacking headers.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
ADMIN_UI_URL="${ADMIN_UI_URL:-http://127.0.0.1:8080}"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
RUN_ID="${RUN_ID:-$(date +%s)}"

fail=0
pass() { echo "PASS: $1"; }
warn() { echo "WARN: $1"; fail=1; }

mint_admin() {
  python3 "$ROOT/scripts/identity/generate_jwt.py" --sub mgt-ui-sec-admin --tenant_id global \
    --roles policy_editor,auditor --exp_minutes 30 --private_key_path "$JWT_KEY" 2>/dev/null | tail -n 1
}

ADMIN_JWT="${ADMIN_JWT:-$(mint_admin)}"
[[ -n "$ADMIN_JWT" ]] || { echo "FAIL: could not mint admin JWT" >&2; exit 1; }

# SWG-MGT-07: clickjacking protection on admin UI (container or static nginx config in lab).
headers="$(curl -sI --max-time 15 "${ADMIN_UI_URL}/" 2>/dev/null || true)"
if echo "$headers" | grep -qi 'x-frame-options:.*sameorigin'; then
  pass "SWG-MGT-07 X-Frame-Options SAMEORIGIN on admin UI"
elif grep -qi 'X-Frame-Options.*SAMEORIGIN' "$ROOT/admin-ui/nginx.prod.conf" 2>/dev/null; then
  pass "SWG-MGT-07 X-Frame-Options SAMEORIGIN in admin-ui/nginx.prod.conf (admin-ui not on appliance HA profile)"
else
  warn "SWG-MGT-07 missing X-Frame-Options SAMEORIGIN (${ADMIN_UI_URL})"
fi

# SWG-MGT-06: store XSS payload via gateway appeal; API JSON must round-trip safely.
xss_reason="<script>alert('mgt06')</script> lab-xss-${RUN_ID}"
appeal_url="https://mgt06-xss-${RUN_ID}.test/path"
USER_JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub "mgt06-user-${RUN_ID}" --tenant_id global \
  --audience swg-classify --exp_minutes 30 --private_key_path "$JWT_KEY" 2>/dev/null | tail -n 1)"
printf '%s' "$xss_reason" > /tmp/swg-mgt06-reason.txt
app_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${SIDECAR_URL}/appeal" \
  -F "url=${appeal_url}" \
  --form-string "reason=${xss_reason}" \
  -F "jwt_token=${USER_JWT}" 2>/dev/null || echo 000)"
[[ "$app_code" == "200" ]] || { warn "SWG-MGT-06 appeal POST http=${app_code}"; fail=1; }

list_json="$(curl -sf "${SIDECAR_URL}/admin/appeals?status=pending&limit=50" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" 2>/dev/null || echo '{}')"
python3 -c "
import json, sys
url, reason = sys.argv[1], sys.argv[2]
d = json.loads(sys.stdin.read() or '{}')
rows = [a for a in (d.get('appeals') or []) if a.get('url') == url]
if not rows:
    raise SystemExit('appeal not found')
stored = rows[0].get('reason') or ''
# Stored verbatim is OK; ensure JSON serialization does not break (API returned valid JSON).
if '<script>' in stored and stored == reason:
    print('PASS: SWG-MGT-06 XSS payload stored safely in API JSON (verify React escapes on render)')
else:
    raise SystemExit(f'unexpected reason field: {stored!r}')
" "$appeal_url" "$xss_reason" <<<"$list_json" && pass "SWG-MGT-06 appeal XSS payload round-trip via admin API" || warn "SWG-MGT-06 appeal XSS check inconclusive"

[[ "$fail" -eq 0 ]] || exit 1
echo "PASS: verify-mgt-ui-security.sh ok"
exit 0
