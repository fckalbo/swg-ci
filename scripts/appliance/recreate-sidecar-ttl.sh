#!/usr/bin/env bash
# Recreate classify sidecars only so compose TTL env is live.
# No image rebuild. No Redis/Mongo/Minio. Lab overlay last.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/ha-compose-lib.sh"
if [[ -f .env ]]; then set -a; # shellcheck disable=SC1091
  source .env || true; set +a; fi
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then set -a; # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env || true; set +a; fi
if [[ -f config/sku/active.env ]]; then set -a; # shellcheck disable=SC1091
  source config/sku/active.env || true; set +a; fi
export FAIL_OPEN="${FAIL_OPEN:-false}"
export PILOT_DEVICE_TOKEN_TTL_SECONDS="${PILOT_DEVICE_TOKEN_TTL_SECONDS:-2592000}"
export CLASSIFY_SERVICE_TOKEN_TTL_SECONDS="${CLASSIFY_SERVICE_TOKEN_TTL_SECONDS:-900}"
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
[[ -n "${ADMIN_DEV_PASSWORD:-}" ]] || { echo "ERROR: ADMIN_DEV_PASSWORD missing"; exit 1; }

echo "==> stores before (must survive)"
docker ps --filter name=swg-project-redis-master --filter name=swg-project-mongo --filter name=swg-project-minio --format '{{.Names}} {{.Status}}'

HA=(docker compose -p swg-project)
for f in "${HA_COMPOSE_FILES[@]}"; do
  HA+=(-f "${ROOT}/${f}")
done
HA+=(--profile appliance --profile ha --profile ha-redundant --profile email)

echo "==> recreate sidecars --no-deps (lab overlay last)"
"${HA[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d

ok=0
for _ in $(seq 1 45); do
  if curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null; then
    ok=1
    break
  fi
  sleep 2
done
[[ "${ok}" == "1" ]] || { echo "FAIL: sidecar-a /health"; exit 1; }

echo "==> TTL / fail-closed"
docker exec swg-project-sidecar-a-1 printenv \
  PILOT_DEVICE_TOKEN_TTL_SECONDS \
  CLASSIFY_SERVICE_TOKEN_TTL_SECONDS \
  FAIL_OPEN

echo "==> stores after"
docker ps --filter name=swg-project-redis-master --filter name=swg-project-mongo --filter name=swg-project-minio --format '{{.Names}} {{.Status}}'
echo "OK: sidecar TTL recreate"
