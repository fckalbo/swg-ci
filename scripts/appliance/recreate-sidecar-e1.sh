#!/usr/bin/env bash
# ForceCommand-safe: recreate sidecar-a with lab-appliance env (DLP_SAAS_RBI_HOSTS).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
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
echo "==> recreate sidecar-a"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a
sleep 5
docker exec swg-project-sidecar-a-1 printenv DLP_SAAS_RBI_HOSTS DLP_ENGINE_CLASSIFY 2>/dev/null || true
echo "recreate-sidecar-e1: done"
