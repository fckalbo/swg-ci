#!/usr/bin/env bash
# Recreate admin-ui (OIDC bake) and grafana_ha (ROOT_URL mgmt). No HA teardown.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
if [[ -f .env ]]; then set -a; # shellcheck disable=SC1091
  source .env || true; set +a; fi
if [[ -f config/sku/active.env ]]; then set -a; # shellcheck disable=SC1091
  source config/sku/active.env || true; set +a; fi
if [[ -z "${ADMIN_DEV_PASSWORD:-}" || -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
  _sc_env="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null || true)"
  if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
    ADMIN_DEV_PASSWORD="$(printf '%s\n' "${_sc_env}" | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
    export ADMIN_DEV_PASSWORD
  fi
  if [[ -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
    ADMIN_PASSWORD_HASH="$(printf '%s\n' "${_sc_env}" | sed -n 's/^ADMIN_PASSWORD_HASH=//p' | head -1 || true)"
    export ADMIN_PASSWORD_HASH
  fi
  unset _sc_env
fi
HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

echo "==> rebuild admin-ui (VITE_OIDC_AUTHORITY)"
"${HA_COMPOSE[@]}" build admin-ui
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui
echo "==> recreate grafana_ha (GF_SERVER_ROOT_URL)"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate grafana_ha
echo "==> wait admin-ui / grafana"
MGMT="${SWG_MGMT_IP:-192.168.122.78}"
for i in $(seq 1 60); do
  ui_ok=0
  gf_ok=0
  curl -sf --max-time 3 "http://${MGMT}:8080/" >/dev/null && ui_ok=1 || true
  # Operator path only — leftover HostPort :3001 is not published.
  curl -sfL --max-time 3 "http://${MGMT}:8080/grafana/" >/dev/null && gf_ok=1 || true
  if [[ "${ui_ok}" -eq 1 && "${gf_ok}" -eq 1 ]]; then
    echo "OK: admin-ui + grafana after ${i}s"
    exit 0
  fi
  sleep 2
done
echo "WARN: admin-ui or grafana not ready" >&2
docker ps --filter name=admin-ui --filter name=grafana_ha --format '{{.Names}} {{.Status}} {{.Ports}}'
exit 1
