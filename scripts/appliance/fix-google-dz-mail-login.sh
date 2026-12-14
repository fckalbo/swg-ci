#!/usr/bin/env bash
# ForceCommand-safe: whitelist regional Google login + rebuild edge snapshot (bust wasm L2 cache).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
ADMIN_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub google-dz-fix --tenant_id global --roles admin,auditor,policy_editor \
  --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
[[ -n "${ADMIN_JWT}" ]] || { echo "ERROR: admin JWT"; exit 1; }

for d in accounts.google.dz google.dz accounts.google.com; do
  echo "== POST /admin/whitelist/add ${d}"
  curl -sS --max-time 20 -X POST "${SIDECAR}/admin/whitelist/add" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" -H "Content-Type: application/json" \
    -d "{\"domain\":\"${d}\"}"
  echo
done

echo "== POST /admin/edge-policy/rebuild?sync=true"
curl -sS --max-time 240 -X POST "${SIDECAR}/admin/edge-policy/rebuild?sync=true" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")"
echo
echo "FIX_GOOGLE_DZ_MAIL_LOGIN_DONE"
