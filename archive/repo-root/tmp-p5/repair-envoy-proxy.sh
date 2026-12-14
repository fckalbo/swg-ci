#!/usr/bin/env bash
# Recreate HA proxy front-end when :80 returns empty reply after reboot/hot-restart.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

"${ROOT}/scripts/appliance/lab-appliance-disk-guard.sh" 2>/dev/null || true

PROXY="${ENVOY_PROXY_URL:-http://127.0.0.1:80}"
LAN_PROXY="${ENVOY_LAN_PROXY_URL:-http://192.168.122.78:80}"

if curl -sf --max-time 8 -x "${PROXY}" http://example.com/ >/dev/null 2>&1; then
  echo "OK: proxy already healthy (${PROXY})"
  exit 0
fi

echo "==> Proxy unhealthy — ensuring Redis Sentinel (sidecar dependency)"
COMPOSE=(docker compose -p swg-project \
  -f docker-compose.yml \
  -f docker-compose.no-gpu.local.yml \
  -f docker-compose.lab-appliance.yml \
  --profile ha --profile ha-sp --profile ha-redundant)
if ! docker ps --format '{{.Names}}' | grep -q 'redis-sentinel-1'; then
  "${COMPOSE[@]}" up -d redis-master redis-replica redis-sentinel-1 redis-sentinel-2 redis-sentinel-3 2>/dev/null || true
  sleep 15
fi

echo "==> Restarting HAProxy + Envoy A/B"
if ! grep -q classify_jwt "${ROOT}/config/envoy-a.yaml" 2>/dev/null; then
  echo "WARN: classify_jwt missing from envoy-a.yaml — patching Wasm config"
  "${ROOT}/scripts/load-test/lab-sync-envoy-classify-jwt.sh" || true
fi
"${COMPOSE[@]}" restart haproxy envoy-a envoy-b 2>/dev/null || \
  docker compose -p swg-project -f docker-compose.yml -f docker-compose.ha-data.yml --profile ha \
    restart haproxy envoy-a envoy-b
sleep 12

for i in $(seq 1 20); do
  if curl -sf --max-time 8 -x "${PROXY}" http://example.com/ >/dev/null 2>&1; then
    echo "OK: proxy ${PROXY} -> example.com (attempt ${i})"
    break
  fi
  sleep 3
done

if ! curl -sf --max-time 10 -x "${PROXY}" http://example.com/ >/dev/null; then
  echo "FAIL: proxy still broken on ${PROXY}" >&2
  exit 1
fi

if curl -sf --max-time 10 -x "${LAN_PROXY}" http://example.com/ >/dev/null; then
  echo "OK: LAN proxy ${LAN_PROXY} -> example.com"
else
  echo "WARN: LAN proxy ${LAN_PROXY} not reachable" >&2
fi

if docker exec swg-project-haproxy-1 sh -c 'ss -ltn 2>/dev/null | grep -q ":80 "' 2>/dev/null; then
  echo "OK: haproxy port 80 listening"
elif docker exec swg-project-envoy-a-1 awk '$2 ~ /:0050$/ && $4 == "0A" {found=1} END{exit !found}' /proc/net/tcp 2>/dev/null; then
  echo "OK: envoy-a port 80 bound"
else
  echo "WARN: could not confirm port 80 bind inside proxy containers" >&2
fi
