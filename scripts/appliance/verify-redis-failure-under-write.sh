#!/usr/bin/env bash
# SWG-HA-09: classify degrades gracefully when Redis is paused (circuit / redis_open).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
REDIS="${REDIS_MASTER_CONTAINER:-swg-project-redis-master-1}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
PAUSE_SECS="${REDIS_CHAOS_PAUSE_SECS:-3}"

CLASSIFY_JWT="${CLASSIFY_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub "redis-chaos-$$" --tenant_id global --audience swg-classify \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"
[[ -n "$CLASSIFY_JWT" ]] || { echo "FAIL: could not mint CLASSIFY_JWT" >&2; exit 1; }

curl -sf "${SIDECAR}/health" >/dev/null || { echo "FAIL: sidecar unhealthy" >&2; exit 1; }

payload='{"url":"http://redis-chaos-'$$'.invalid/","method":"GET","ja3_hash":"","jwt_token":"'"$CLASSIFY_JWT"'"}'
hdr="$(mktemp)"
body="$(mktemp)"
cleanup() {
  docker unpause "$REDIS" >/dev/null 2>&1 || true
  rm -f "$hdr" "$body"
}
trap cleanup EXIT

echo "==> SWG-HA-09 pausing Redis during classify"
docker pause "$REDIS" >/dev/null
sleep 1

http_code="$(curl -s -o "$body" -D "$hdr" -w '%{http_code}' --max-time 15 -X POST "${SIDECAR}/classify" \
  -H "Content-Type: application/json" \
  -d "$payload" || echo 000)"

docker unpause "$REDIS" >/dev/null
sleep 2

degraded=""
if grep -qi 'x-swg-degraded: redis_open' "$hdr"; then
  degraded="header"
elif grep -q '"reason"[[:space:]]*:[[:space:]]*"redis_open"' "$body"; then
  degraded="body"
fi

if [[ "$http_code" == "200" && -n "$degraded" ]]; then
  echo "PASS: SWG-HA-09 redis failure under classify (200 + ${degraded} redis_open)"
  exit 0
fi

if [[ "$http_code" == "503" ]]; then
  echo "PASS: SWG-HA-09 redis failure under classify (503 fail-closed path)"
  exit 0
fi

echo "FAIL: SWG-HA-09 expected degraded classify during Redis pause, got http=${http_code} degraded=${degraded:-none}" >&2
echo "body: $(head -c 200 "$body")" >&2
exit 1
