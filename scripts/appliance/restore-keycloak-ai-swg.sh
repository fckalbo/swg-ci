#!/usr/bin/env bash
# Re-run keycloak-init after a Keycloak start-dev recreate (ephemeral H2, no volume).
# ForceCommand-safe. Does not recreate Keycloak or sidecars.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

if [[ -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT}/config/dynamic/appliance-lan-ip.env" || true
  set +a
fi

container_env() {
  local name="$1" key="$2"
  docker inspect "${name}" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n "s/^${key}=//p" | head -1 || true
}

if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  ADMIN_DEV_PASSWORD="$(container_env swg-project-sidecar-a-1 ADMIN_DEV_PASSWORD)"
fi
if [[ -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
  ADMIN_PASSWORD_HASH="$(container_env swg-project-sidecar-a-1 ADMIN_PASSWORD_HASH)"
fi
if [[ -z "${KEYCLOAK_ADMIN_USER:-}" ]]; then
  KEYCLOAK_ADMIN_USER="$(container_env swg-project-keycloak-1 KEYCLOAK_ADMIN)"
  KEYCLOAK_ADMIN_USER="${KEYCLOAK_ADMIN_USER:-$(container_env swg-project-keycloak-1 KC_BOOTSTRAP_ADMIN_USERNAME)}"
fi
if [[ -z "${KEYCLOAK_ADMIN_PASSWORD:-}" ]]; then
  KEYCLOAK_ADMIN_PASSWORD="$(container_env swg-project-keycloak-1 KEYCLOAK_ADMIN_PASSWORD)"
  KEYCLOAK_ADMIN_PASSWORD="${KEYCLOAK_ADMIN_PASSWORD:-$(container_env swg-project-keycloak-1 KC_BOOTSTRAP_ADMIN_PASSWORD)}"
fi
export ADMIN_DEV_PASSWORD ADMIN_PASSWORD_HASH KEYCLOAK_ADMIN_USER KEYCLOAK_ADMIN_PASSWORD SWG_MGMT_IP SWG_DATA_IP
if [[ -z "${ADMIN_DEV_PASSWORD:-}" || -z "${KEYCLOAK_ADMIN_PASSWORD:-}" ]]; then
  echo "ERROR: missing ADMIN_DEV_PASSWORD or KEYCLOAK_ADMIN_PASSWORD" >&2
  exit 1
fi

echo "==> keycloak-init (idempotent ai-swg realm)"
"${HA_COMPOSE[@]}" up --no-deps --no-build keycloak-init

echo "==> wait for /realms/ai-swg"
deadline=$((SECONDS + 60))
while true; do
  code="$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8090/realms/ai-swg || echo 000)"
  echo "  /realms/ai-swg HTTP ${code}"
  if [[ "${code}" == "200" ]]; then
    echo "OK: ai-swg realm present"
    exit 0
  fi
  if (( SECONDS >= deadline )); then
    echo "ERROR: ai-swg realm not ready" >&2
    exit 1
  fi
  sleep 3
done
