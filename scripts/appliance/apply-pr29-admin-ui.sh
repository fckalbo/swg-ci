#!/usr/bin/env bash
# ForceCommand-safe: rebuild admin-ui after PR29–31 UI pages.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
rm -f sidecar/app/m3/config.py 2>/dev/null || true
HA_COMPOSE=(
  docker compose -p swg-project
  -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email
)
docker build -f admin-ui/Dockerfile.prod -t swg-project-admin-ui admin-ui
"${HA_COMPOSE[@]}" up -d --no-deps admin-ui
echo "PASS apply-pr29-admin-ui"
