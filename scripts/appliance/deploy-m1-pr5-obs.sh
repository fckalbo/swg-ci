#!/usr/bin/env bash
# ForceCommand-safe: reload M1 PR5 Alertmanager/Grafana surfaces (HA stack names).
# CLI lives at scripts/ops/swg-admin.py (no sidecar rebuild).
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

echo "==> recreate prometheus_ha (alert-rules.yml bind-mount)"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate prometheus_ha

# Dashboard JSON is bind-mounted; recreate grafana_ha only if file missing inside
if ! docker exec swg-project-grafana_ha-1 test -f /var/lib/grafana/dashboards/m1-security-sensors.json 2>/dev/null; then
  echo "==> recreate grafana_ha (dashboard missing)"
  "${HA_COMPOSE[@]}" up -d --no-deps --force-recreate grafana_ha
else
  echo "==> grafana_ha already has m1-security-sensors.json"
fi

# Do not start legacy non-HA prometheus/grafana (port clash on :9090 / empty volumes)
docker rm -f swg-project-prometheus-1 swg-project-grafana-1 2>/dev/null || true

sleep 2
docker exec swg-project-prometheus_ha-1 wget -qO- --post-data='' http://127.0.0.1:9090/-/reload || true
docker exec swg-project-prometheus_ha-1 grep -q ClamAVDown /etc/prometheus/alert-rules.yml
echo "deploy-m1-pr5-obs: done"
