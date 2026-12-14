#!/usr/bin/env bash
# SWG-ML-07: classify survives Triton pause (fail-open / timeout path).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
TRITON="${TRITON_CONTAINER:-swg-project-triton-1}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
PAUSE_SECS="${TRITON_CHAOS_PAUSE_SECS:-5}"

CLASSIFY_JWT="${CLASSIFY_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub "triton-stall-$$" --tenant_id global --audience swg-classify \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"
[[ -n "$CLASSIFY_JWT" ]] || { echo "FAIL: could not mint CLASSIFY_JWT" >&2; exit 1; }

docker ps --format '{{.Names}}' | grep -qx "$TRITON" || {
  echo "SKIP: SWG-ML-07 ${TRITON} not running" >&2
  exit 2
}

curl -sf "${SIDECAR}/health" >/dev/null || { echo "FAIL: sidecar unhealthy" >&2; exit 1; }

payload='{"url":"http://triton-stall-'$$'.invalid/path","method":"GET","ja3_hash":"","jwt_token":"'"$CLASSIFY_JWT"'"}'
hdr="$(mktemp)"
body="$(mktemp)"
cleanup() {
  docker unpause "$TRITON" >/dev/null 2>&1 || true
  rm -f "$hdr" "$body"
}
trap cleanup EXIT

echo "==> SWG-ML-07 pausing Triton during classify"
docker pause "$TRITON" >/dev/null
sleep 1

http_code="$(curl -s -o "$body" -D "$hdr" -w '%{http_code}' --max-time 30 -X POST "${SIDECAR}/classify" \
  -H "Content-Type: application/json" \
  -d "$payload" || echo 000)"

docker unpause "$TRITON" >/dev/null

if [[ "$http_code" == "200" ]]; then
  echo "PASS: SWG-ML-07 triton stall classify returned 200 (fail-open or policy-only path)"
  exit 0
fi

if [[ "$http_code" == "503" ]]; then
  echo "PASS: SWG-ML-07 triton stall classify returned 503 (fail-closed tenant)"
  exit 0
fi

echo "FAIL: SWG-ML-07 unexpected classify http=${http_code} during Triton pause" >&2
exit 1
