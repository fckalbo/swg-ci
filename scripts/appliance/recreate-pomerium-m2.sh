#!/usr/bin/env bash
# ForceCommand-safe: recreate Pomerium + demo upstream after config/command fix.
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

"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate ztna-demo-app
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate pomerium
echo "recreate-pomerium-m2: done"
"${HA_COMPOSE[@]}" ps pomerium ztna-demo-app || true
