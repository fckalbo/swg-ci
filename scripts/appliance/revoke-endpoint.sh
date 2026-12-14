#!/usr/bin/env bash
# ForceCommand-safe POST /admin/endpoints/{device_id}/revoke
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
DID="${1:?usage: revoke-endpoint.sh <device_id>}"
ROLES="${2:-admin}"
TOKEN="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub revoke-endpoint --tenant_id global --roles "${ROLES}" \
  --audience swg-admin-api \
  --private_key_path "${ROOT}/config/jwt/private.pem" | tail -n1)"
curl -sS --max-time 8 -X POST -H @"$(amastan_bearer_hdr "${TOKEN}")" \
  "http://127.0.0.1:8010/admin/endpoints/${DID}/revoke"
echo
