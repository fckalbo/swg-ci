#!/usr/bin/env bash
# Restart bind-mounted cert-rotator, light sidecar-a rebuild, admin-ui --no-deps.
# Not a full HA deploy. Does not recreate Redis/Mongo/Minio.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
if [[ -f .env ]]; then set -a; # shellcheck disable=SC1091
  source .env || true; set +a; fi
if [[ -f config/sku/active.env ]]; then set -a; # shellcheck disable=SC1091
  source config/sku/active.env || true; set +a; fi
export GOBLIN_HOP_CA_FILE="${GOBLIN_HOP_CA_FILE:-}"
export FAIL_OPEN=false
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

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

echo "==> restart cert-rotator (bind-mounted /scripts)"
docker restart swg-project-cert-rotator-1
deadline=$((SECONDS + 60))
while true; do
  cr="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' swg-project-cert-rotator-1 2>/dev/null || echo missing)"
  echo "  cert-rotator=${cr}"
  if [[ "${cr}" == "healthy" ]]; then
    break
  fi
  if (( SECONDS >= deadline )); then
    echo "ERROR: cert-rotator health wait timed out" >&2
    exit 1
  fi
  sleep 2
done

echo "==> light rebuild sidecar-a (abort route)"
"${HA_COMPOSE[@]}" build sidecar-a
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a

echo "==> rebuild admin-ui --no-deps (type-to-confirm + Abort)"
"${HA_COMPOSE[@]}" build admin-ui
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui

echo "==> wait sidecar-a /health and rotator /healthz"
ok=0
for _ in $(seq 1 40); do
  if curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null \
    && curl -sf --max-time 3 http://127.0.0.1:9099/healthz >/dev/null; then
    ok=1
    break
  fi
  sleep 2
done
[[ "${ok}" == "1" ]] || { echo "FAIL: sidecar/rotator health" >&2; exit 1; }
echo "OK: rotator + sidecar-a + admin-ui"
docker exec swg-project-sidecar-a-1 printenv FAIL_OPEN GOBLIN_HOP_CA_FILE || true
