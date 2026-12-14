#!/usr/bin/env bash
# ForceCommand-safe: rebuild/recreate sidecars + admin-ui without pulling Minio.
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ -f config/dynamic/appliance-lan-ip.env ]] && set -a && # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env && set +a
HA=(docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f docker-compose.lab-appliance.yml --profile appliance --profile ha --profile ha-redundant --profile email)
mkdir -p data/report-artifacts
echo "==> build sidecars + admin-ui (cached layers OK)"
"${HA[@]}" build sidecar-a sidecar-b sidecar-c sidecar-d admin-ui
echo "==> recreate without deps (skip Minio pull)"
"${HA[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d admin-ui
"${HA[@]}" up -d --no-deps mail-processing-sidecar || true
sleep 10
echo "==> reporting module?"
docker exec swg-project-sidecar-a-1 ls /app/app/reporting/sections | head
echo "==> catalog probe (expect 401 without JWT)"
docker exec swg-project-sidecar-a-1 curl -sS -o /tmp/cat.json -w "%{http_code}" http://127.0.0.1:8000/api/v1/reports/catalog || true
echo
head -c 120 /tmp/cat.json 2>/dev/null || true
echo
echo "recreate-sidecar-admin-reports: DONE"
