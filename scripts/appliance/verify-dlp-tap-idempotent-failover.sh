#!/usr/bin/env bash
# Phase 4.1 — DLP tap idempotent consumer: enqueue → done key → duplicate reclaim skips rescan.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
CONTAINER="${DLP_TAP_CONTAINER:-swg-project-sidecar-a-1}"
RUN_ID="${RUN_ID:-$(date +%s)}"

metric() {
  local name="$1"
  docker exec "$CONTAINER" curl -sf localhost:8000/metrics 2>/dev/null \
    | grep "^${name}" | awk '{print $2; exit}' || echo 0
}

redis_get() {
  local key="$1"
  local rp
  rp="$(docker exec swg-project-redis-master-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
  local auth=()
  [[ -n "$rp" ]] && auth=(-a "$rp")
  docker exec swg-project-redis-master-1 redis-cli "${auth[@]}" GET "$key" 2>/dev/null || true
}

CHUNK="$(python3 -c 'import base64; print(base64.b64encode(b"4111111111111111").decode())')"
JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub dlp-tap-idem --tenant_id global --audience swg-classify 2>/dev/null | tail -1)"

# Isolated test lane: trim backlog so the new message is processed promptly (lab only).
RP="$(docker exec swg-project-redis-master-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
AUTH=()
[[ -n "$RP" ]] && AUTH=(-a "$RP")

LEADER_KEY="swg:sidecar:background_leader"

ensure_background_leader() {
  local holder stuck=0 n=0 c
  holder="$(redis_get "$LEADER_KEY")"
  [[ -z "$holder" ]] && return 0
  for c in a b c d; do
    n=$((n + 1))
    if docker logs "swg-project-sidecar-${c}-1" 2>&1 | tail -40 | grep -q "another worker holds the lock"; then
      stuck=$((stuck + 1))
    fi
  done
  if [[ "$stuck" -eq "$n" && "$n" -gt 0 ]]; then
    echo "WARN: stale background leader lock (holder=$holder) — clearing for tap consumer"
    docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" DEL "$LEADER_KEY" >/dev/null 2>&1 || true
    sleep 5
  fi
}

ensure_background_leader
BACKLOG="$(docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" XLEN swg:dlp:tap:chunks 2>/dev/null || echo 0)"
if [[ "${BACKLOG:-0}" -gt 50 ]]; then
  echo "WARN: tap stream backlog=$BACKLOG — trimming for idempotency test (lab only)"
  docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" XTRIM swg:dlp:tap:chunks MAXLEN 0 >/dev/null
fi

RESP="$(curl -sf -X POST "$SIDECAR/dlp/tap/enqueue" \
  -H @"$(amastan_bearer_hdr "$JWT")" \
  -H "Content-Type: application/json" \
  -d "{\"url\":\"http://idem-${RUN_ID}.invalid/upload\",\"method\":\"POST\",\"chunk_b64\":\"${CHUNK}\",\"offset\":0}")"
MSG_ID="$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('msg_id',''))" "$RESP")"
[[ -n "$MSG_ID" ]] || { echo "FAIL: enqueue missing msg_id: $RESP" >&2; exit 1; }
echo "==> enqueued msg_id=$MSG_ID"

DONE_KEY="swg:dlp:tap:done:${MSG_ID}"
PROC_BEFORE="$(metric swg_dlp_tap_stream_processed_total)"

deadline=$((SECONDS + 180))
cleared_leader=0
while (( SECONDS < deadline )); do
  if [[ -n "$(redis_get "$DONE_KEY")" ]]; then
    break
  fi
  if (( SECONDS > 30 && cleared_leader == 0 )); then
    ensure_background_leader
    cleared_leader=1
  fi
  sleep 2
done

if [[ -z "$(redis_get "$DONE_KEY")" ]]; then
  echo "FAIL: done key $DONE_KEY not set within 180s (leader lock or worker stalled?)" >&2
  exit 1
fi
PROC_DELTA=$(( $(metric swg_dlp_tap_stream_processed_total) - PROC_BEFORE ))
echo "==> done key present (processed_delta=$PROC_DELTA)"

echo "==> unit test: duplicate reclaim skips rescan"
docker exec "$CONTAINER" pip install -q pytest pytest-asyncio 2>/dev/null || true
docker exec -w /app "$CONTAINER" python3 -m pytest -c /dev/null \
  -p pytest_asyncio \
  "/swg-repo/sidecar/tests/test_dlp_tap_worker.py::test_process_tap_message_skips_already_done" -q 2>&1 | tail -5

echo "PASS: DLP tap idempotent consumer (done key + duplicate skip test)"
exit 0
