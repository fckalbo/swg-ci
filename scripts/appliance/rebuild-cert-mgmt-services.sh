#!/usr/bin/env bash
# Rebuild Certificate Management path only (rotator + sidecars + admin-ui).
set -euo pipefail
ROOT=/home/swg/swg-project
cd "${ROOT}"

# Compose requires ADMIN_DEV_PASSWORD etc. Prefer .env; else harvest from running sidecar.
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
  ADMIN_DEV_PASSWORD="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
  export ADMIN_DEV_PASSWORD
fi
if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  echo "ERROR: ADMIN_DEV_PASSWORD unset and could not read from sidecar-a" >&2
  exit 1
fi

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

echo "==> build cert-rotator + sidecars + admin-ui"
"${HA_COMPOSE[@]}" build cert-rotator sidecar-a sidecar-b sidecar-c sidecar-d admin-ui

echo "==> recreate those services"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate cert-rotator sidecar-a sidecar-b sidecar-c sidecar-d admin-ui

echo "==> health probes"
sleep 3
curl -sf http://127.0.0.1:8010/health >/dev/null && echo "sidecar-a health OK" || echo "WARN: sidecar health"
curl -sf http://127.0.0.1:9099/healthz >/dev/null && echo "cert-rotator healthz OK" || \
  docker exec swg-project-cert-rotator-1 python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9099/healthz', timeout=3).read().decode())" && echo "cert-rotator (in-container) OK" || \
  echo "WARN: cert-rotator health"

echo "rebuild-cert-mgmt-services: done"
