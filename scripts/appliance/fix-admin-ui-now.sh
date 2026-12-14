#!/usr/bin/env bash
# Restore admin-ui: grafana DNS alias + rebuild/restart nginx prod container.
set -euo pipefail
ROOT=/home/swg/swg-project
cd "$ROOT"

if [[ -f .env ]]; then set -a; # shellcheck disable=SC1091
  source .env || true; set +a; fi
if [[ -f config/sku/active.env ]]; then set -a; # shellcheck disable=SC1091
  source config/sku/active.env || true; set +a; fi
if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  ADMIN_DEV_PASSWORD="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
  export ADMIN_DEV_PASSWORD
fi
[[ -n "${ADMIN_DEV_PASSWORD:-}" ]] || { echo "ERROR: ADMIN_DEV_PASSWORD missing"; exit 1; }

NET=swg-project_swg-network
GF=swg-project-grafana_ha-1

echo "==> ensure grafana has swg-grafana + grafana aliases"
if docker ps --format '{{.Names}}' | grep -qx "$GF"; then
  # Re-attach with both aliases (disconnect first if already on network).
  docker network disconnect "$NET" "$GF" 2>/dev/null || true
  docker network connect --alias swg-grafana --alias grafana "$NET" "$GF"
  echo "grafana aliases reattached"
else
  echo "WARN: $GF not running"
fi

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

echo "==> rebuild + recreate admin-ui"
"${HA_COMPOSE[@]}" build admin-ui
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui

echo "==> wait for :8080"
for i in $(seq 1 40); do
  if curl -sf --max-time 3 http://127.0.0.1:8080/ >/dev/null; then
    echo "admin-ui OK on http://127.0.0.1:8080/"
    docker ps --filter name=admin-ui --format '{{.Names}} {{.Status}} {{.Ports}}'
    exit 0
  fi
  sleep 2
done
echo "ERROR: admin-ui still down"
docker ps -a --filter name=admin-ui --format '{{.Names}} {{.Status}} {{.Ports}}'
docker logs swg-project-admin-ui-1 --tail 50 || true
exit 1
