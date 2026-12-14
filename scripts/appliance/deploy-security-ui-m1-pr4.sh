#!/usr/bin/env bash
# ForceCommand-safe: M1 PR4 Admin Security UI + admin scan/dns API wrappers.
# Rebuilds sidecars + admin-ui only (no Quay/minio full stack pull).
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

echo "==> build sidecar-a + admin-ui (PR4)"
"${HA_COMPOSE[@]}" build sidecar-a admin-ui

echo "==> recreate sidecar-a (admin APIs) + admin-ui"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui

# Keep other sidecars in sync for HA classify path (same image tag after build)
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-b sidecar-c sidecar-d || true

echo "deploy-security-ui-m1-pr4: done"
