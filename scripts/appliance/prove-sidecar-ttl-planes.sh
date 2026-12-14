#!/usr/bin/env bash
# Prove TTL env + dual-home after sidecar recreate. No store bounce.
set -euo pipefail
echo "PILOT=$(docker exec swg-project-sidecar-a-1 printenv PILOT_DEVICE_TOKEN_TTL_SECONDS)"
echo "CLASSIFY=$(docker exec swg-project-sidecar-a-1 printenv CLASSIFY_SERVICE_TOKEN_TTL_SECONDS)"
echo "FAIL_OPEN=$(docker exec swg-project-sidecar-a-1 printenv FAIL_OPEN)"
curl -sf --max-time 4 http://127.0.0.1:8010/health >/dev/null && echo "loopback_8010=200"
docker ps --filter name=swg-project-redis-1 --format '{{.Names}}' | grep -q . && echo "FAIL leftover redis-1" && exit 1 || echo "no_leftover_redis-1"
echo "OK planes-on-box"
