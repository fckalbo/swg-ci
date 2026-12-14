#!/usr/bin/env bash
# ForceCommand-safe: hot-patch trap-page warn onto sidecar-a (+ rebuild admin-ui).
# Does not touch agent / dlp-worker / Envoy Wasm path.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECAR="${TRAP_SIDECAR:-swg-project-sidecar-a-1}"

echo "==> docker cp phish module + wiring → ${SIDECAR}"
docker exec "${SIDECAR}" mkdir -p /app/app/phish
docker cp "${ROOT}/sidecar/app/phish/__init__.py" "${SIDECAR}:/app/app/phish/__init__.py"
docker cp "${ROOT}/sidecar/app/phish/service.py" "${SIDECAR}:/app/app/phish/service.py"
docker cp "${ROOT}/sidecar/app/phish/routes.py" "${SIDECAR}:/app/app/phish/routes.py"
docker cp "${ROOT}/sidecar/app/config.py" "${SIDECAR}:/app/app/config.py"
docker cp "${ROOT}/sidecar/app/main.py" "${SIDECAR}:/app/app/main.py"
docker cp "${ROOT}/sidecar/app/correlation/routes.py" "${SIDECAR}:/app/app/correlation/routes.py"

echo "==> restart ${SIDECAR}"
docker restart "${SIDECAR}" >/dev/null
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
  code="$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 http://127.0.0.1:8010/ready 2>/dev/null || echo 0)"
  if [[ "$code" == "200" ]]; then
    echo "FACT sidecar_ready=200 after ${i}s"
    break
  fi
  sleep 2
done

if [[ "${TRAP_SKIP_ADMIN_UI:-0}" == "1" ]]; then
  echo "SKIP: admin-ui rebuild (TRAP_SKIP_ADMIN_UI=1)"
else
  echo "==> rebuild admin-ui (Phish warn page)"
  HA_COMPOSE='docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f docker-compose.lab-appliance.yml --profile appliance --profile ha --profile ha-redundant --profile email'
  ${HA_COMPOSE} build admin-ui
  ${HA_COMPOSE} up -d --no-deps admin-ui
  echo "FACT admin_ui rebuilt"
fi

echo "PASS apply-trap-page-warn"
