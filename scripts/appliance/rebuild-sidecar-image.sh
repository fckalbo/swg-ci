#!/usr/bin/env bash
# Rebuild sidecar images (a–d) from repo and restart with proxy repair.
# Run on the appliance from repo root, or via SSH from dev machine.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SWG_SKU_OVERLAY="${SWG_SKU_OVERLAY:-50}"
HA_COMPOSE="${HA_COMPOSE:-docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.lab-appliance.yml -f compose/archive/docker-compose.ha-data.yml -f compose/archive/docker-compose.email.yml -f compose/sku/docker-compose.sku-${SWG_SKU_OVERLAY:-50}.yml --profile appliance --profile ha --profile ha-sp --profile ha-redundant --profile email}"

section() { printf '\n==> %s\n' "$1"; }

section "Ensure JWT keys (sidecar + Envoy classify)"
if [[ ! -f config/jwt/private.pem ]]; then
  mkdir -p config/jwt
  openssl genrsa -out config/jwt/private.pem 2048 2>/dev/null
  openssl rsa -in config/jwt/private.pem -pubout -out config/jwt/public.pem 2>/dev/null
  chmod 600 config/jwt/private.pem
fi

section "Ensure Redis Sentinel entrypoint exists"
if [[ ! -f config/redis/sentinel-entrypoint.sh ]]; then
  echo "WARN: missing config/redis/sentinel-entrypoint.sh — start sentinels may fail" >&2
fi

section "Build sidecar-a/b/c/d images"
${HA_COMPOSE} build sidecar-a sidecar-b sidecar-c sidecar-d

section "Recreate sidecar containers"
${HA_COMPOSE} up -d --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d

section "Wait for sidecar-a health"
for i in $(seq 1 40); do
  if curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null 2>&1; then
    echo "OK: sidecar-a healthy (attempt ${i})"
    break
  fi
  sleep 3
done
curl -sf http://127.0.0.1:8010/health || {
  echo "WARN: sidecar-a not healthy yet" >&2
}

section "Start Redis Sentinels (sidecar dependency)"
${HA_COMPOSE} up -d redis-sentinel-1 redis-sentinel-2 redis-sentinel-3 2>/dev/null || true

section "Repair Envoy proxy + sync classify JWT after sidecar restart"
chmod +x scripts/appliance/repair-envoy-proxy.sh scripts/load-test/lab-sync-envoy-classify-jwt.sh
./scripts/appliance/repair-envoy-proxy.sh || true
./scripts/load-test/lab-sync-envoy-classify-jwt.sh
${HA_COMPOSE} restart envoy-a envoy-b haproxy 2>/dev/null || true
sleep 8

section "Proxy smoke test"
code="$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:80 http://example.com/ || echo 0)"
echo "HTTP proxy example.com -> ${code}"

section "Verify blocklist fixes baked into image"
docker exec swg-project-sidecar-a-1 grep -c "_merge_domain_into_bulk" /app/app/blocklist_local.py
docker exec swg-project-sidecar-a-1 grep -c "is_blocklist_domain_live" /app/app/policy/repository.py

echo ""
echo "rebuild-sidecar-image: done"
