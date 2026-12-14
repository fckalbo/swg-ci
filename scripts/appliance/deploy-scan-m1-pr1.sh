#!/usr/bin/env bash
# ForceCommand-safe: M1 PR1 bring-up without Quay/minio pull (known 401).
# Rebuilds sidecars, pulls clamav from Docker Hub, recreates scan path only.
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

export FF_FILE_SCAN_ENABLED="${FF_FILE_SCAN_ENABLED:-true}"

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

echo "==> build sidecar-a..d (scan module)"
"${HA_COMPOSE[@]}" build sidecar-a sidecar-b sidecar-c sidecar-d

echo "==> pull clamav/clamav:stable (Docker Hub; skip quay/minio)"
docker pull clamav/clamav:stable

echo "==> up clamav (no deps) + recreate sidecars"
"${HA_COMPOSE[@]}" up -d --no-deps clamav
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d

echo "==> print scan env on sidecar-a"
docker exec swg-project-sidecar-a-1 printenv CLAMAV_HOST CLAMAV_PORT SCAN_FAIL_MODE FF_FILE_SCAN_ENABLED || true

echo "deploy-scan-m1-pr1: done"
