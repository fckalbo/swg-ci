#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source /home/swg/swg-project/.env 2>/dev/null || true
PASS="${REDIS_PASSWORD:-${REDIS_PASS:-}}"
if [[ -z "$PASS" ]]; then
  PASS=$(grep -E '^REDIS_PASSWORD=' /home/swg/swg-project/.env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"' || true)
fi
AUTH=()
[[ -n "$PASS" ]] && AUTH=(-a "$PASS")
echo "==> keys"
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning KEYS 'swg:rbi:pending:*'
for k in $(docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning KEYS 'swg:rbi:pending:*'); do
  echo "KEY=$k VAL=$(docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning GET "$k")"
done
