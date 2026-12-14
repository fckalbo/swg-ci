#!/usr/bin/env bash
# ForceCommand-safe: mint an admin JWT and one enrollment code on the appliance.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" \
  --sub lab-win11 --tenant_id global --roles admin --audience swg-admin-api \
  --private_key_path "$ROOT/config/jwt/private.pem" | tail -1)"
[[ -n "$JWT" && "$JWT" == eyJ* ]] || { echo "FAIL: jwt" >&2; exit 1; }
curl -sf -X POST http://127.0.0.1:8010/admin/endpoints/enrollment-codes \
  -H @"$(amastan_bearer_hdr "${JWT}")" -H 'Content-Type: application/json' \
  -d '{"ttl_minutes":60,"max_uses":1}'
echo
