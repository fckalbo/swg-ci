#!/usr/bin/env bash
# Recreate sidecar-a only (pick up lab Goblin hop TLS env). No image rebuild.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
if [[ -f .env ]]; then set -a; # shellcheck disable=SC1091
  source .env || true; set +a; fi
if [[ -f config/sku/active.env ]]; then set -a; # shellcheck disable=SC1091
  source config/sku/active.env || true; set +a; fi
# Lab Goblin hop may use a private CA; leave GOBLIN_HOP_CA_FILE unset for default hop TLS.
export GOBLIN_HOP_CA_FILE="${GOBLIN_HOP_CA_FILE:-}"
export FAIL_OPEN=false
if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  ADMIN_DEV_PASSWORD="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
  export ADMIN_DEV_PASSWORD
fi
HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a
for i in $(seq 1 40); do
  if curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null; then
    echo "OK: sidecar-a health after ${i}s"
    docker exec swg-project-sidecar-a-1 printenv FAIL_OPEN GOBLIN_HOP_CA_FILE TRITON_INFER_TIMEOUT_SEC GUNICORN_WORKERS
    exit 0
  fi
  sleep 2
done
echo "WARN: sidecar-a health not ready" >&2
exit 1
