#!/usr/bin/env bash
# Redis Sentinel health + optional failover smoke (SWG-HA-02, SWG-HA-07).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SENTINEL="${REDIS_SENTINEL_CONTAINER:-swg-project-redis-sentinel-1-1}"
MASTER="${REDIS_MASTER_CONTAINER:-swg-project-redis-master-1}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
MASTER_NAME="${REDIS_SENTINEL_MASTER_NAME:-mymaster}"

redis_cli() {
  docker exec "$1" redis-cli "${@:2}" 2>/dev/null
}

if ! docker ps --format '{{.Names}}' | grep -qE 'redis-sentinel-1|redis-sentinel-1-1'; then
  echo "SKIP: Redis Sentinel containers not running (need ha-redundant profile)"
  exit 0
fi

SENTINEL="$(docker ps --format '{{.Names}}' | grep redis-sentinel-1 | head -1)"

info="$(redis_cli "$SENTINEL" -p 26379 SENTINEL master "$MASTER_NAME" || true)"
if ! echo "$info" | grep -q 'ip'; then
  echo "FAIL: sentinel master info unavailable" >&2
  exit 1
fi

quorum="$(redis_cli "$SENTINEL" -p 26379 SENTINEL ckquorum "$MASTER_NAME" || true)"
echo "OK: Sentinel quorum: ${quorum:-unknown}"

curl -sf "${SIDECAR}/health" >/dev/null || { echo "FAIL: sidecar health before failover" >&2; exit 1; }

if [[ "${RUN_REDIS_FAILOVER:-0}" != "1" ]]; then
  echo "PASS: SWG-HA-02 sentinel healthy (failover skipped; set RUN_REDIS_FAILOVER=1)"
  exit 0
fi

echo "==> Stop $MASTER for sentinel failover"
docker stop "$MASTER" >/dev/null
sleep 12

new_master="$(redis_cli "$SENTINEL" -p 26379 SENTINEL get-master-addr-by-name "$MASTER_NAME" | head -2 | tr '\n' ' ')"
curl -sf "${SIDECAR}/health" >/dev/null || {
  echo "FAIL: sidecar unhealthy after redis failover (master=$new_master)" >&2
  docker start "$MASTER" >/dev/null || true
  exit 1
}

echo "==> Restart former master $MASTER"
docker start "$MASTER" >/dev/null
sleep 8

echo "PASS: SWG-HA-02 redis sentinel failover sidecar ok (master=$new_master)"
