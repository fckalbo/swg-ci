#!/usr/bin/env bash
# ForceCommand-safe: PR18 One Story deepen — hydrate DLP/RBI onto investigation case detail.
# Correlator projection + read-only links only. Not CRM / not EDR / not a second case store.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/correlation/hydrate.py
  app/correlation/routes.py
  app/correlation/store.py
  app/correlation/worker.py
  app/correlation/events.py
  app/correlation/proxy_emit.py
)

echo "==> docker cp PR18 correlation into sidecars"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "skip missing $c"
    continue
  fi
  for rel in "${FILES[@]}"; do
    src="${ROOT}/sidecar/${rel}"
    if [[ ! -f "$src" ]]; then
      echo "MISSING $src" >&2
      exit 1
    fi
    docker cp "$src" "${c}:/app/${rel}"
  done
  echo "copied -> $c"
done

echo "==> restart sidecars to reload modules"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if docker ps --format '{{.Names}}' | grep -qx "$c"; then
    docker restart "$c" >/dev/null
  fi
done

echo "==> wait sidecar-a :8010"
for i in $(seq 1 60); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || curl -sf -o /dev/null "http://127.0.0.1:8010/healthz"; then
    echo "sidecar-a ready (${i})"
    break
  fi
  sleep 1
done

echo "==> admin-ui rebuild (CaseDetail DLP/RBI panels)"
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
UI_DOCKERFILE=""
if [[ -f admin-ui/Dockerfile.prod ]]; then
  UI_DOCKERFILE=admin-ui/Dockerfile.prod
elif [[ -f admin-ui/Dockerfile ]]; then
  UI_DOCKERFILE=admin-ui/Dockerfile
fi
if [[ -n "${UI_DOCKERFILE}" ]]; then
  # compose build uses service Dockerfile; force prod file when service default missing
  docker build -f "${UI_DOCKERFILE}" -t swg-project-admin-ui admin-ui
  "${HA_COMPOSE[@]}" up -d --no-deps admin-ui
else
  echo "WARN: admin-ui Dockerfile missing — skip UI rebuild"
fi

echo "PASS apply-pr18"
