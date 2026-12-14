#!/usr/bin/env bash
# SWG-MGT-09: classify API rate limit returns 429 when CLASSIFY_RATE_LIMIT_RPS is enabled.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
LIMIT_RPS="${CLASSIFY_RATE_LIMIT_TEST_RPS:-5}"
BURST="${RATE_LIMIT_BURST:-15}"

CLASSIFY_JWT="${CLASSIFY_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub "rate-limit-test-$$" --tenant_id global --audience swg-classify \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"
[[ -n "$CLASSIFY_JWT" ]] || { echo "FAIL: could not mint CLASSIFY_JWT" >&2; exit 1; }

lab_sidecar_env_begin "$LIMIT_RPS" ""

payload='{"url":"http://example.com/","method":"GET","ja3_hash":"","jwt_token":"'"$CLASSIFY_JWT"'"}'
tmp="$(mktemp)"
cleanup() { lab_sidecar_env_end; rm -f "$tmp"; }
trap cleanup EXIT

for _ in $(seq 1 "$BURST"); do
  curl -s -o /dev/null -w '%{http_code}\n' -X POST "${SIDECAR}/classify" \
    -H "Content-Type: application/json" \
    -d "$payload" >>"$tmp"
done

count_429="$(grep -c '^429$' "$tmp" || true)"
count_200="$(grep -c '^200$' "$tmp" || true)"

if [[ "$count_429" -ge 1 ]]; then
  echo "PASS: SWG-MGT-09 classify rate limit (${count_429} x 429, ${count_200} x 200, limit_rps=${LIMIT_RPS})"
  exit 0
fi

echo "FAIL: SWG-MGT-09 expected >=1 HTTP 429, got: $(tr '\n' ' ' < "$tmp")" >&2
exit 1
