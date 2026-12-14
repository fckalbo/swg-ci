#!/usr/bin/env bash
# ForceCommand-safe: hot-patch PR17c Shadow-IT polish (+ optional FF). No agent/dlp-worker.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/config.py
  app/analytics/__init__.py
  app/analytics/shadow_catalog.py
  app/analytics/shadow_polish.py
  app/routes/shadow_it.py
)

echo "==> docker cp PR17c into sidecars"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" || { echo "skip $c"; continue; }
  docker exec "$c" mkdir -p /app/app/analytics
  for rel in "${FILES[@]}"; do
    docker cp "${ROOT}/sidecar/${rel}" "${c}:/app/${rel}"
  done
  echo "copied -> $c"
done

for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" && docker restart "$c" >/dev/null
done

for i in $(seq 1 40); do
  curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && { echo "sidecar-a ready (${i})"; break; }
  sleep 1
done

if [[ "${APPLY_PR17C_ENABLE_FF:-0}" == "1" ]]; then
  echo "==> recreate sidecars with FF_SHADOW_IT_POLISH=true"
  export FF_SHADOW_IT_POLISH=true
  HA_COMPOSE=(docker compose -p swg-project
    -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml
    -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml
    -f docker-compose.lab-appliance.yml
    --profile appliance --profile ha --profile ha-redundant --profile email)
  "${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d
  for i in $(seq 1 60); do
    curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && break
    sleep 2
  done
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker ps --format '{{.Names}}' | grep -qx "$c" || continue
    docker exec "$c" mkdir -p /app/app/analytics
    for rel in "${FILES[@]}"; do
      docker cp "${ROOT}/sidecar/${rel}" "${c}:/app/${rel}"
    done
    docker restart "$c" >/dev/null
  done
  for i in $(seq 1 40); do
    curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && break
    sleep 1
  done
fi

echo "PASS apply-pr17c-shadow-it"
