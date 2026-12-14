#!/usr/bin/env bash
# ForceCommand-safe: hot-patch road_28 A–E modules onto live sidecars (+ policy packs).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/config.py
  app/m3/packs.py
  app/m3/casb.py
  app/m3/routes.py
  app/m3/ai_safe.py
  app/m3/rego_preview.py
  app/intel/service.py
  app/integrations/email_emitter.py
  app/integrations/email_ingest_routes.py
)

echo "==> docker cp R28 modules"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "skip missing $c"
    continue
  fi
  docker exec "$c" mkdir -p /app/app/m3 /app/app/intel /app/app/integrations
  for rel in "${FILES[@]}"; do
    src="${ROOT}/sidecar/${rel}"
    [[ -f "$src" ]] || { echo "MISSING $src" >&2; exit 1; }
    docker cp "$src" "${c}:/app/${rel}"
  done
  # policy-packs are bind-mounted from host config/policy-packs (RO) — rsync host only
  echo "copied -> $c"
done

echo "==> restart sidecars"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if docker ps --format '{{.Names}}' | grep -qx "$c"; then
    docker restart "$c" >/dev/null
  fi
done

echo "==> wait /ready"
for i in $(seq 1 90); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready"; then
    echo "ready (${i})"
    break
  fi
  sleep 1
done
curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || { echo "FAIL: sidecar not ready"; exit 1; }

if [[ "${R28_SKIP_ADMIN_UI:-0}" == "1" ]]; then
  echo "SKIP admin-ui"
else
  echo "==> rebuild admin-ui (optional)"
  if [[ -f admin-ui/Dockerfile.prod ]]; then
    HA_COMPOSE=(docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f docker-compose.lab-appliance.yml --profile appliance --profile ha --profile ha-redundant --profile email)
    docker build -f admin-ui/Dockerfile.prod -t swg-project-admin-ui admin-ui
    "${HA_COMPOSE[@]}" up -d --no-deps admin-ui || true
  fi
fi
echo "PASS apply-road28-band"
