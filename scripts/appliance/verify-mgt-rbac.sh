#!/usr/bin/env bash
# Management RBAC probes (SWG-MGT-04 operator escalation, SWG-MGT-12 pilot inventory).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"

ADMIN_JWT="${ADMIN_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub mgt-admin --tenant_id global --roles policy_editor,admin \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"
EDITOR_JWT="${EDITOR_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub mgt-editor --tenant_id global --roles policy_editor \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"

code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${SIDECAR}/admin/trigger-learner" \
  -H @"$(amastan_bearer_hdr "${EDITOR_JWT}")" 2>/dev/null || echo 0)"
if [[ "$code" == "403" || "$code" == "401" ]]; then
  echo "PASS: SWG-MGT-04 policy_editor trigger-learner -> $code"
else
  echo "FAIL: SWG-MGT-04 expected 401/403 got $code" >&2
  exit 1
fi

inv="$(curl -s -o /dev/null -w '%{http_code}' "${SIDECAR}/admin/endpoints" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" 2>/dev/null || echo 0)"
if [[ "$inv" == "200" ]]; then
  echo "PASS: SWG-MGT-12 GET /admin/endpoints -> 200"
else
  echo "WARN: SWG-MGT-12 /admin/endpoints -> $inv"
fi

bad="$(curl -s -o /dev/null -w '%{http_code}' "${SIDECAR}/admin/endpoints" \
  -H "Authorization: Bearer not.a.valid.jwt" 2>/dev/null || echo 0)"
if [[ "$bad" == "401" || "$bad" == "403" ]]; then
  echo "PASS: SWG-ID-08 bad JWT rejected -> $bad"
else
  echo "FAIL: SWG-ID-08 expected 401/403 got $bad" >&2
  exit 1
fi

forged="$(curl -s -o /dev/null -w '%{http_code}' "${SIDECAR}/admin/endpoints" \
  -H "Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhdHRhY2tlciJ9." 2>/dev/null || echo 0)"
if [[ "$forged" == "401" || "$forged" == "403" ]]; then
  echo "PASS: SWG-ID-08 alg=none JWT rejected -> $forged"
else
  echo "WARN: SWG-ID-08 alg=none JWT -> $forged"
fi
