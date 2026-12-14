#!/usr/bin/env bash
# Quick smoke: POST /appeal via gateway only (no block-page step).
# Full E2E (block HTML + appeal + admin): ./scripts/ops/test-appeal-e2e.sh
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

GATEWAY_URL="${GATEWAY_URL:-http://127.0.0.1}"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
if [[ -z "${ADMIN_JWT:-}" ]]; then
  ADMIN_JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub appeal-admin --tenant_id global \
    --roles policy_editor,auditor --exp_minutes 120 --private_key_path "$JWT_KEY" 2>/dev/null | tail -n 1)"
fi
if [[ -z "${USER_JWT:-}" ]]; then
  USER_JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub appeal-user --tenant_id global \
    --exp_minutes 120 --private_key_path "$JWT_KEY" 2>/dev/null | tail -n 1)"
fi

if [[ -z "$USER_JWT" || -z "$ADMIN_JWT" ]]; then
  echo "ERROR: Could not mint JWTs. Run from repo root with config/jwt keys present." >&2
  exit 1
fi

echo "==> POST ${GATEWAY_URL}/appeal (via gateway)"
HTTP_CODE="$(curl -sS -o /tmp/swg-appeal-gw.html -w '%{http_code}' -X POST "${GATEWAY_URL}/appeal" \
  -F "url=https://appeal-gateway-test.example/path" \
  -F "reason=Gateway appeal smoke test" \
  -F "jwt_token=${USER_JWT}")"
if [[ "$HTTP_CODE" != "200" ]]; then
  echo "ERROR: expected HTTP 200 from gateway /appeal, got ${HTTP_CODE}" >&2
  head -c 500 /tmp/swg-appeal-gw.html || true
  echo >&2
  exit 1
fi
if ! grep -qi 'appeal was submitted' /tmp/swg-appeal-gw.html; then
  echo "ERROR: success HTML missing from gateway response" >&2
  exit 1
fi
echo "Gateway appeal OK (saved /tmp/swg-appeal-gw.html)"

echo "==> GET pending appeals via sidecar admin API"
LIST_JSON="$(curl -fsS "${SIDECAR_URL}/admin/appeals?status=pending&limit=5" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")")"
python3 -c "
import json, sys
d = json.load(sys.stdin)
appeals = d.get('appeals') or []
url = 'https://appeal-gateway-test.example/path'
found = any(a.get('url') == url for a in appeals)
if not found:
    print('WARN: newest gateway appeal not in first page; raw:', json.dumps(d)[:400], file=sys.stderr)
    sys.exit(0)
print('Appeal visible in admin list for', url)
" <<<"$LIST_JSON"

echo "PASS: appeal gateway E2E smoke test"
