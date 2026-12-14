#!/usr/bin/env bash
# ForceCommand-safe: hot-patch lab-completable polish modules (A–D) onto live sidecars.
# No new correlator store. No agent. No prevent/classify flips. No Community FF default ON.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/correlation/hydrate.py
  app/correlation/email_pack.py
  app/m3/audit_bundle.py
  app/phish/service.py
  app/phish/routes.py
  app/runbooks/service.py
  app/runbooks/routes.py
  app/runbooks/__init__.py
)

echo "==> docker cp lab-completable polish into sidecars"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "skip missing $c"
    continue
  fi
  docker exec "$c" mkdir -p /app/app/phish /app/app/runbooks /app/app/m3 /app/app/correlation /app/config/runbooks
  for rel in "${FILES[@]}"; do
    src="${ROOT}/sidecar/${rel}"
    [[ -f "$src" ]] || { echo "MISSING $src" >&2; exit 1; }
    docker cp "$src" "${c}:/app/${rel}"
  done
  if [[ -d "${ROOT}/config/runbooks" ]]; then
    docker cp "${ROOT}/config/runbooks/." "${c}:/app/config/runbooks/"
  fi
  if [[ -f "${ROOT}/sidecar/app/phish/__init__.py" ]]; then
    docker cp "${ROOT}/sidecar/app/phish/__init__.py" "${c}:/app/app/phish/__init__.py"
  fi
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

if [[ "${LC_SKIP_ADMIN_UI:-0}" == "1" ]]; then
  echo "SKIP: admin-ui rebuild (LC_SKIP_ADMIN_UI=1)"
else
  echo "==> rebuild admin-ui (cases/audit/phish/runbooks polish)"
  HA_COMPOSE=(
    docker compose -p swg-project
    -f docker-compose.yml
    -f docker-compose.no-gpu.local.yml
    -f docker-compose.stabilization.yml
    -f compose/archive/docker-compose.email.yml
    -f compose/archive/docker-compose.ha-data.yml
    -f docker-compose.lab-appliance.yml
    --profile appliance --profile ha --profile ha-redundant --profile email
  )
  if [[ -f admin-ui/Dockerfile.prod ]]; then
    docker build -f admin-ui/Dockerfile.prod -t swg-project-admin-ui admin-ui
    "${HA_COMPOSE[@]}" up -d --no-deps admin-ui
  else
    echo "WARN: admin-ui Dockerfile.prod missing — skip UI rebuild"
  fi
fi

echo "PASS apply-lab-completable-band"
