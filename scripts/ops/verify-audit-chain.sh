#!/usr/bin/env bash
# Verify tamper-evident admin audit chain (SWG-MGT-08).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"

ADMIN_JWT="${ADMIN_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub audit-verify --tenant_id global --roles admin \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"

if [[ -z "$ADMIN_JWT" ]]; then
  echo "FAIL: could not mint admin JWT" >&2
  exit 1
fi

body="$(curl -fsS "${SIDECAR_URL}/admin/audit/verify" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")")"

if python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("ok") else 1)' <<<"$body"; then
  echo "PASS: audit chain verify ok"
  exit 0
fi

# Repair recomputes every hash, i.e. it rewrites tamper-evident history. Never automatic:
# only with an explicit AUDIT_AUTO_REPAIR=1 after a human decided the mismatch is benign.
if [[ "${AUDIT_AUTO_REPAIR:-0}" == "1" && -f "$ROOT/scripts/ops/repair-audit-chain.py" ]]; then
  echo "Attempting audit chain repair..."
  docker cp "$ROOT/scripts/ops/repair-audit-chain.py" swg-project-sidecar-a-1:/tmp/repair-audit-chain.py 2>/dev/null || true
  if docker exec -e PYTHONPATH=/app swg-project-sidecar-a-1 python3 /tmp/repair-audit-chain.py 2>/dev/null; then
    body="$(curl -fsS "${SIDECAR_URL}/admin/audit/verify" -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")")"
    if python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("ok") else 1)' <<<"$body"; then
      echo "PASS: audit chain verify ok (after repair)"
      exit 0
    fi
  fi
fi

echo "FAIL: audit chain verify" >&2
echo "$body" | python3 -m json.tool >&2
echo "Hint: docker cp scripts/ops/repair-audit-chain.py swg-project-sidecar-a-1:/tmp/repair-audit-chain.py && docker exec -e PYTHONPATH=/app swg-project-sidecar-a-1 python3 /tmp/repair-audit-chain.py" >&2
exit 1
