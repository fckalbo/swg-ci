#!/usr/bin/env bash
# ForceCommand-safe: PR11 Case Assembly v1 (sidecar + admin-ui). No agent/tray.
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

export FF_CORRELATOR_ENABLED="${FF_CORRELATOR_ENABLED:-true}"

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

echo "==> build sidecar-a + admin-ui (PR11 Case Assembly)"
"${HA_COMPOSE[@]}" build sidecar-a admin-ui

echo "==> recreate sidecars + admin-ui"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-b sidecar-c sidecar-d || true

echo "deploy-case-assembly-pr11: done (FF_CORRELATOR_ENABLED=${FF_CORRELATOR_ENABLED})"
