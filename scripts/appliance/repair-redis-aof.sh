#!/usr/bin/env bash
# Repair Redis master AOF corruption after unclean shutdown (lab HA profile).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MASTER="${REDIS_MASTER_CONTAINER:-swg-project-redis-master-1}"
VOLUME="${REDIS_MASTER_VOLUME:-swg-project_redis_master_data}"

redis_up() {
  docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -q "^${MASTER} .*healthy"
}

if redis_up; then
  echo "OK: ${MASTER} healthy"
  exit 0
fi

status="$(docker ps -a --format '{{.Names}} {{.Status}}' 2>/dev/null | grep "^${MASTER} " || true)"
echo "==> Redis master not healthy: ${status:-missing}"

if docker ps -a --format '{{.Names}}' | grep -q "^${MASTER}$"; then
  if docker logs "${MASTER}" 2>&1 | tail -20 | grep -q 'Bad file format reading the append only file'; then
    echo "==> AOF corruption detected — running redis-check-aof --fix"
    docker stop "${MASTER}" >/dev/null 2>&1 || true
    if docker run --rm -i -v "${VOLUME}:/data" redis:8.8.0 \
      sh -c 'yes | redis-check-aof --fix /data/appendonlydir/appendonly.aof.manifest' 2>&1 | tail -5; then
      echo "OK: AOF repair completed"
    else
      echo "WARN: AOF repair failed — see docker logs" >&2
      exit 1
    fi
    docker start "${MASTER}" >/dev/null 2>&1 || true
    for i in $(seq 1 20); do
      redis_up && { echo "OK: ${MASTER} healthy after AOF repair (attempt ${i})"; exit 0; }
      sleep 2
    done
    echo "FAIL: ${MASTER} still unhealthy after AOF repair" >&2
    exit 1
  fi
fi

echo "WARN: ${MASTER} unhealthy (non-AOF or unknown) — try: docker restart ${MASTER}" >&2
exit 1
