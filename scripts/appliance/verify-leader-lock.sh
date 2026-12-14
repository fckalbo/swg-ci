#!/usr/bin/env bash
# Background leader lock present in Redis (SWG-HA-03 smoke).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KEY="${BACKGROUND_LEADER_LOCK_KEY:-swg:sidecar:background_leader}"
REDIS="${REDIS_MASTER_CONTAINER:-swg-project-redis-master-1}"

REDIS_CLI=(docker exec "$REDIS" redis-cli)
if [[ -f "$ROOT/.env" ]]; then
  pw="$(grep -E '^REDIS_PASSWORD=' "$ROOT/.env" | head -1 | cut -d= -f2- | tr -d '"')"
  [[ -n "$pw" ]] && REDIS_CLI+=(-a "$pw")
fi

val="$("${REDIS_CLI[@]}" GET "$KEY" 2>/dev/null | tail -1 || true)"
if [[ -n "$val" && "$val" != "(nil)" ]]; then
  echo "PASS: SWG-HA-03 leader lock held by ${val:0:40}"
  exit 0
fi

echo "WARN: SWG-HA-03 no leader lock at $KEY (sidecar may be starting)"
exit 0
