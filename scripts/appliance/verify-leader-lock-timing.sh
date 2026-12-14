#!/usr/bin/env bash
# SWG-HA-08: leader lock survives brief Redis outage; sidecar stays healthy (Phase 6B).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
REDIS="${REDIS_MASTER_CONTAINER:-swg-project-redis-master-1}"
KEY="${BACKGROUND_LEADER_LOCK_KEY:-swg:sidecar:background_leader}"
PAUSE_SECS="${LEADER_LOCK_REDIS_PAUSE_SECS:-4}"

curl -sf "${SIDECAR_URL}/health" >/dev/null || { echo "FAIL: sidecar unhealthy before chaos" >&2; exit 1; }

before="$(lab_redis_cli GET "$KEY" 2>/dev/null | tail -1 | tr -d '\r')"
[[ -n "$before" && "$before" != "(nil)" ]] || {
  echo "SKIP: SWG-HA-08 no leader lock before test (sidecar starting?)" >&2
  exit 2
}

echo "==> SWG-HA-08 pausing Redis ${PAUSE_SECS}s (leader=${before:0:36}…)"
docker pause "$REDIS" >/dev/null
sleep "$PAUSE_SECS"
docker unpause "$REDIS" >/dev/null

for _ in $(seq 1 20); do
  if lab_redis_cli PING 2>/dev/null | tail -1 | grep -q PONG; then
    break
  fi
  sleep 1
done

if ! curl -sf "${SIDECAR_URL}/health" >/dev/null; then
  echo "FAIL: SWG-HA-08 sidecar unhealthy after Redis unpause" >&2
  exit 1
fi

after=""
for _ in $(seq 1 30); do
  after="$(lab_redis_cli GET "$KEY" 2>/dev/null | tail -1 | tr -d '\r')"
  if [[ -n "$after" && "$after" != "(nil)" ]]; then
    break
  fi
  sleep 2
done

if [[ -z "$after" || "$after" == "(nil)" ]]; then
  echo "FAIL: SWG-HA-08 leader lock not re-acquired within 60s" >&2
  exit 1
fi

echo "PASS: SWG-HA-08 leader lock timing (redis pause ${PAUSE_SECS}s, holder=${after:0:36}…)"
exit 0
