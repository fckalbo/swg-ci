#!/usr/bin/env bash
# SWG-MGT-10: admin write rate limit returns 429 when ADMIN_WRITE_RATE_LIMIT_PER_MIN is low.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
LIMIT_PER_MIN="${ADMIN_WRITE_RATE_LIMIT_TEST:-2}"
BURST="${ADMIN_RATE_BURST:-5}"
RUN_ID="${RUN_ID:-$(date +%s)}"

ADMIN_JWT="${ADMIN_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub "admin-rate-test-${RUN_ID}" --tenant_id global --roles policy_editor,admin \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"
[[ -n "$ADMIN_JWT" ]] || { echo "FAIL: could not mint ADMIN_JWT" >&2; exit 1; }

lab_sidecar_env_begin "" "$LIMIT_PER_MIN"

tmp="$(mktemp)"
cleanup() { lab_sidecar_env_end; rm -f "$tmp"; }
trap cleanup EXIT

for i in $(seq 1 "$BURST"); do
  domain="rate-test-${RUN_ID}-${i}.invalid"
  curl -s -o /dev/null -w '%{http_code}\n' -X POST "${SIDECAR}/admin/blocklist/add" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"${domain}\"}" >>"$tmp"
done

count_429="$(grep -c '^429$' "$tmp" || true)"
count_ok="$(grep -Ec '^(200|201)$' "$tmp" || true)"

if [[ "$count_429" -ge 1 ]]; then
  echo "PASS: SWG-MGT-10 admin write rate limit (${count_429} x 429, ${count_ok} x 200, limit_per_min=${LIMIT_PER_MIN})"
  exit 0
fi

echo "FAIL: SWG-MGT-10 expected >=1 HTTP 429, got: $(tr '\n' ' ' < "$tmp")" >&2
exit 1
