#!/usr/bin/env bash
# Rebuild Admin UI image only. No Redis/Mongo/Minio recreate. No sidecar recreate.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env || true
  set +a
fi
if [[ -f config/sku/active.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/sku/active.env || true
  set +a
fi
if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  ADMIN_DEV_PASSWORD="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
  export ADMIN_DEV_PASSWORD
fi
if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  echo "ERROR: ADMIN_DEV_PASSWORD missing (not in .env or sidecar-a)" >&2
  exit 1
fi
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
fi
HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

echo "==> build admin-ui"
"${HA_COMPOSE[@]}" build admin-ui
echo "==> up admin-ui --no-deps (no store recreate)"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui
echo "==> wait Admin UI"
ok=0
for _ in $(seq 1 40); do
  if curl -sf --max-time 3 "http://${SWG_MGMT_IP:-127.0.0.1}:8080/" >/dev/null; then
    ok=1
    break
  fi
  sleep 2
done
if [[ "${ok}" -ne 1 ]]; then
  echo "ERROR: Admin UI :8080 did not recover" >&2
  exit 1
fi
echo "OK: admin-ui"
