#!/usr/bin/env bash
# ForceCommand-safe GET of a sidecar admin path (Bearer via local JWT mint).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
PATH_Q="${1:?usage: dump-admin-json.sh /admin/network/desired}"
ROLES="${2:-superadmin}"
TOKEN="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub dump-admin-json --tenant_id global --roles "${ROLES}" \
  --audience swg-admin-api \
  --private_key_path "${ROOT}/config/jwt/private.pem" | tail -n1)"
curl -sS --max-time 8 -H @"$(amastan_bearer_hdr "${TOKEN}")" \
  "http://127.0.0.1:8010${PATH_Q}"
echo
