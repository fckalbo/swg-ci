#!/usr/bin/env bash
# ForceCommand-safe: R27-A One Story per-source honesty (ff_19) onto live sidecars.
# No new store/joins. No agent / dlp-worker. Admin UI optional (R27A_SKIP_ADMIN_UI=1).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/correlation/hydrate.py
  app/correlation/email_pack.py
)

echo "==> docker cp R27-A hydrate + email_pack into sidecars"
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

echo "==> restart sidecars (import hydrate)"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if docker ps --format '{{.Names}}' | grep -qx "$c"; then
    docker restart "$c" >/dev/null
  fi
done

echo "==> wait sidecar-a :8010"
for i in $(seq 1 60); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready"; then
    echo "sidecar-a ready (${i})"
    break
  fi
  sleep 1
done
curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || { echo "FAIL: sidecar not ready"; exit 1; }

if [[ "${R27A_SKIP_ADMIN_UI:-0}" == "1" ]]; then
  echo "SKIP: admin-ui rebuild (R27A_SKIP_ADMIN_UI=1)"
else
  echo "==> rebuild admin-ui (CaseDetail per-source honesty)"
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

echo "PASS apply-road27-ff19-onescreen"
