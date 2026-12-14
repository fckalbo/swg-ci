#!/usr/bin/env bash
# ForceCommand-safe: hot-patch PR19 directory identity onto live sidecar-a (+ rebuild admin-ui).
# Does not touch agent / dlp-worker / Envoy.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECAR="${PR19_SIDECAR:-swg-project-sidecar-a-1}"
ADMIN_UI="${PR19_ADMIN_UI:-swg-project-admin-ui-1}"

echo "==> docker cp sidecar identity modules → ${SIDECAR}"
docker cp "${ROOT}/sidecar/app/admin_keycloak_ldap.py" "${SIDECAR}:/app/app/admin_keycloak_ldap.py"
docker cp "${ROOT}/sidecar/app/admin_directory_users.py" "${SIDECAR}:/app/app/admin_directory_users.py"

echo "==> restart ${SIDECAR}"
docker restart "${SIDECAR}" >/dev/null
# Wait for /ready or /admin to answer.
for i in 1 2 3 4 5 6 7 8 9 10; do
  code="$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 http://127.0.0.1:8010/ready 2>/dev/null || echo 0)"
  if [[ "$code" == "200" ]]; then
    echo "FACT sidecar_ready=200 after ${i}s"
    break
  fi
  sleep 2
done

if [[ "${PR19_SKIP_ADMIN_UI:-0}" == "1" ]]; then
  echo "SKIP: admin-ui rebuild (PR19_SKIP_ADMIN_UI=1)"
else
  echo "==> rebuild admin-ui (Identity honesty badge)"
  HA_COMPOSE='docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f docker-compose.lab-appliance.yml --profile appliance --profile ha --profile ha-redundant --profile email'
  ${HA_COMPOSE} build admin-ui
  ${HA_COMPOSE} up -d --no-deps admin-ui
  echo "FACT admin_ui=${ADMIN_UI} rebuilt"
fi

echo "PASS apply-pr19-directory-identity"
