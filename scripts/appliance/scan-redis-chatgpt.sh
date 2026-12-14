#!/usr/bin/env bash
set -euo pipefail
PASS="$(grep -E '^REDIS_PASSWORD=' /home/swg/swg-project/.env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"' || true)"
AUTH=()
[[ -n "$PASS" ]] && AUTH=(-a "$PASS")
echo "==> scan chatgpt|verdict|rbi"
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning --scan --pattern '*chatgpt*'
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning --scan --pattern 'swg:verdict*'
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning --scan --pattern '*rbi*'
# sentinel replicas?
docker ps --format '{{.Names}}' | grep redis
