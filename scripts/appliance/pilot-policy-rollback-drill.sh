#!/usr/bin/env bash
# Gate B — policy rollback drill: blocklist add → verify block → remove → verify allow.
#
#   ./scripts/appliance/pilot-policy-rollback-drill.sh
#   ROLLBACK_MAX_SEC=300 ./scripts/appliance/pilot-policy-rollback-drill.sh
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PROXY="${PROXY_URL:-http://127.0.0.1:80}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
RUN_ID="${RUN_ID:-$(date +%s)}"
TEST_HOST="pilot-rollback-${RUN_ID}.invalid"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
ROLLBACK_MAX_SEC="${ROLLBACK_MAX_SEC:-300}"
OUT="${OUT_DIR:-${ROOT}/benchmark-results/pilot-rollback-$(date +%Y%m%d-%H%M%S)}"

mkdir -p "$OUT"

ADMIN_JWT="${ADMIN_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub pilot-rollback --tenant_id global --roles policy_editor,admin \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"
[[ -n "$ADMIN_JWT" ]] || { echo "FAIL: no admin JWT" >&2; exit 1; }

blocklist_add() {
  curl -sf -X POST "${SIDECAR}/admin/blocklist/add" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"${TEST_HOST}\"}"
}

blocklist_remove() {
  curl -sf -X POST "${SIDECAR}/admin/blocklist/remove" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"${TEST_HOST}\"}"
}

rebuild_edge() {
  curl -sf -X POST "${SIDECAR}/admin/edge-policy/rebuild?sync=true" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" >/dev/null
}

proxy_code() {
  curl -s -o /dev/null -w '%{http_code}' -x "$PROXY" -H "Host: ${TEST_HOST}" \
    --max-time 15 "http://${TEST_HOST}/" 2>/dev/null || echo 000
}

echo "==> Pilot policy rollback drill → $OUT"
echo "    test_host=$TEST_HOST proxy=$PROXY max_rollback_sec=$ROLLBACK_MAX_SEC"

if ! curl -sf --max-time 10 -x "$PROXY" http://example.com/ >/dev/null; then
  echo "WARN: proxy unhealthy — restarting Envoy/HAProxy"
  docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 swg-project-haproxy-1 2>/dev/null || true
  sleep 10
  curl -sf --max-time 10 -x "$PROXY" http://example.com/ >/dev/null \
    || { echo "FAIL: proxy not reachable at $PROXY" >&2; exit 1; }
fi

t0=$SECONDS

echo "==> add blocklist + rebuild edge"
blocklist_add >/dev/null
rebuild_edge
sleep 3

block_code="$(proxy_code)"
echo "    blocked probe: http=$block_code"
if [[ "$block_code" != "403" ]]; then
  echo "FAIL: expected 403 after blocklist add, got $block_code" | tee "$OUT/result.txt"
  blocklist_remove >/dev/null 2>&1 || true
  rebuild_edge 2>/dev/null || true
  exit 1
fi
echo "PASS: block enforced (403)"

rollback_start=$SECONDS
echo "==> rollback: remove blocklist + rebuild edge + sync Wasm"
blocklist_remove >/dev/null
rebuild_edge
bash "${ROOT}/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" >/dev/null 2>&1 \
  || docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 swg-project-haproxy-1 2>/dev/null || true

allow_code="403"
for _ in $(seq 1 24); do
  sleep 5
  allow_code="$(proxy_code)"
  [[ "$allow_code" != "403" ]] && break
done

if [[ "$allow_code" == "403" ]]; then
  echo "    still 403 after sync — hard Envoy restart"
  docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 swg-project-haproxy-1 2>/dev/null || true
  sleep 10
  allow_code="$(proxy_code)"
fi

rollback_sec=$(( SECONDS - rollback_start ))
total_sec=$(( SECONDS - t0 ))

echo "    allow probe: http=$allow_code rollback_sec=$rollback_sec"
{
  echo "test_host=$TEST_HOST"
  echo "block_code=$block_code"
  echo "allow_code=$allow_code"
  echo "rollback_sec=$rollback_sec"
  echo "total_sec=$total_sec"
  echo "finished=$(date -Iseconds)"
} >"$OUT/result.txt"

if [[ "$allow_code" == "403" ]]; then
  echo "FAIL: still blocked after rollback (403)" | tee -a "$OUT/result.txt"
  exit 1
fi
# Allow = policy no longer blocks (403 gone); .invalid may DNS-fail (000) which is OK.
if [[ "$allow_code" == "000" ]]; then
  echo "PASS: policy allow (SWG not blocking; upstream/DNS unavailable for .invalid)"
else
  echo "PASS: policy allow (http=$allow_code)"
fi

if [[ "$rollback_sec" -gt "$ROLLBACK_MAX_SEC" ]]; then
  echo "FAIL: rollback took ${rollback_sec}s > ${ROLLBACK_MAX_SEC}s" | tee -a "$OUT/result.txt"
  exit 1
fi

echo "PASS: policy rollback drill (${rollback_sec}s <= ${ROLLBACK_MAX_SEC}s)"
echo "PASS: pilot policy rollback drill" | tee "$OUT/result.txt"
exit 0
