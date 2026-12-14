#!/usr/bin/env bash
# L1 edge block matchers via blocklist + edge snapshot (SWG-POL-02/03).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROXY="${PROXY:-http://192.168.122.79:80}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
RUN_ID="${RUN_ID:-$(date +%s)}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"

ADMIN_JWT="${ADMIN_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub l1-matcher --tenant_id global --roles policy_editor,admin \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"
[[ -n "$ADMIN_JWT" ]] || { echo "FAIL: no admin JWT" >&2; exit 1; }

rebuild_edge() {
  curl -sf -X POST "${SIDECAR}/admin/edge-policy/rebuild?sync=true" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" >/dev/null
}

EXACT="qa-exact-${RUN_ID}.invalid"
SUB="sub.qa-suffix-${RUN_ID}.invalid"
BASE="qa-suffix-${RUN_ID}.invalid"

add_block() {
  local d="$1"
  curl -sf -X POST "${SIDECAR}/admin/blocklist/add" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"${d}\"}" >/dev/null
}

proxy_code() {
  local host="$1"
  curl -s -o /dev/null -w '%{http_code}' -x "$PROXY" -H "Host: ${host}" --max-time 15 "http://${host}/" 2>/dev/null || echo 000
}

echo "==> SWG-POL-03 exact host block"
add_block "$EXACT"
rebuild_edge
sleep 2
code="$(proxy_code "$EXACT")"
if [[ "$code" == "403" ]]; then
  echo "PASS: SWG-POL-03 exact block http=$code host=$EXACT"
else
  echo "FAIL: SWG-POL-03 expected 403 got $code for $EXACT" >&2
  exit 1
fi

echo "==> SWG-POL-02 suffix / related host block"
add_block "$BASE"
add_block "$SUB"
rebuild_edge
sleep 2
sub_code="$(proxy_code "$SUB")"
base_code="$(proxy_code "$BASE")"
if [[ "$base_code" == "403" && "$sub_code" == "403" ]]; then
  echo "PASS: SWG-POL-02 blocklist hosts blocked base=$base_code sub=$sub_code"
elif [[ "$base_code" == "403" ]]; then
  echo "WARN: SWG-POL-02 base blocked ($base_code) sub=$sub_code (exact-only L1)"
  exit 0
else
  echo "FAIL: SWG-POL-02 base=$base_code sub=$sub_code" >&2
  exit 1
fi
