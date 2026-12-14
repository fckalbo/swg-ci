#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export FF_ZTNA_ENABLED="${FF_ZTNA_ENABLED:-true}"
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
"${HA_COMPOSE[@]}" build sidecar-a
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-b sidecar-c sidecar-d || true
echo recreate-sidecars-m2: done
