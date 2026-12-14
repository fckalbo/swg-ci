#!/usr/bin/env bash
# ForceCommand-safe: rebuild sidecar + admin-ui + start dlp-worker (Wave 1/1b).
# Does not tear down Redis/Mongo/Envoy. Requires breakglass or script allowlist.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

./scripts/appliance/ensure-admin-dev-password-env.sh

if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
fi

HA_COMPOSE=(
  docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email
)

echo "==> build sidecar + admin-ui + dlp-worker + dlp-engine"
"${HA_COMPOSE[@]}" build sidecar-a sidecar-b sidecar-c sidecar-d admin-ui dlp-worker dlp-engine

echo "==> recreate sidecars / admin-ui / dlp-worker / dlp-engine"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d admin-ui dlp-worker dlp-engine

echo "==> wait healthy"
for i in $(seq 1 40); do
  if curl -fsS -o /dev/null --max-time 3 http://127.0.0.1:8010/readyz \
    && curl -fsS -o /dev/null --max-time 3 http://127.0.0.1:8080/; then
    echo "OK: sidecar :8010 + admin-ui :8080 responding (attempt $i)"
    break
  fi
  sleep 3
done

echo "==> dlp-worker status"
docker ps --filter name=dlp-worker --format '{{.Names}} {{.Status}}' || true
docker inspect -f '{{.State.Health.Status}}' swg-project-dlp-worker-1 2>/dev/null || true

echo "deploy-dlp-wave1b-services: done"
