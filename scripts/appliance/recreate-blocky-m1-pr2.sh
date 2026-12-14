#!/usr/bin/env bash
# ForceCommand-safe: recreate Blocky only (healthcheck tweak).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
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
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate blocky
sleep 5
cid="$("${HA_COMPOSE[@]}" ps -q blocky)"
docker inspect -f '{{.State.Health.Status}}' "${cid}" || true
echo "recreate-blocky-m1-pr2: done"
