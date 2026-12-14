#!/usr/bin/env bash
# ForceCommand-safe: hot-patch PR17b CASB-lite AI deepen onto live sidecars (+ optional FF + admin-ui).
# Does not touch agent / dlp-worker / Envoy. Community default FF_CASB_AI_SAFE=false.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/m3/ai_safe.py
  app/m3/casb.py
  app/m3/routes.py
)

echo "==> docker cp PR17b python into sidecars"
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
for i in $(seq 1 40); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || curl -sf -o /dev/null "http://127.0.0.1:8010/healthz"; then
    echo "sidecar-a ready (${i})"
    break
  fi
  sleep 1
done

# Lab verify opt-in: recreate with FF_CASB_AI_SAFE=true (Community compose default stays false).
if [[ "${APPLY_PR17B_ENABLE_FF:-0}" == "1" ]]; then
  echo "==> recreate sidecars with FF_CASB_AI_SAFE=true (lab)"
  export FF_CASB_AI_SAFE=true
  HA_COMPOSE=(docker compose -p swg-project
    -f docker-compose.yml
    -f docker-compose.no-gpu.local.yml
    -f docker-compose.stabilization.yml
    -f compose/archive/docker-compose.email.yml
    -f compose/archive/docker-compose.ha-data.yml
    -f docker-compose.lab-appliance.yml
    --profile appliance --profile ha --profile ha-redundant --profile email)
  "${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d
  for i in $(seq 1 60); do
    if curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || curl -sf -o /dev/null "http://127.0.0.1:8010/healthz"; then
      echo "sidecar-a ready after FF recreate (${i})"
      break
    fi
    sleep 2
  done
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
      continue
    fi
    for rel in "${FILES[@]}"; do
      docker cp "${ROOT}/sidecar/${rel}" "${c}:/app/${rel}"
    done
    docker restart "$c" >/dev/null
  done
  for i in $(seq 1 40); do
    if curl -sf -o /dev/null "http://127.0.0.1:8010/ready"; then
      break
    fi
    sleep 1
  done
fi

if [[ "${PR17B_SKIP_ADMIN_UI:-0}" == "1" ]]; then
  echo "SKIP: admin-ui rebuild (PR17B_SKIP_ADMIN_UI=1)"
else
  echo "==> rebuild admin-ui (CASB AI usage + policy templates)"
  HA_COMPOSE='docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f docker-compose.lab-appliance.yml --profile appliance --profile ha --profile ha-redundant --profile email'
  ${HA_COMPOSE} build admin-ui
  ${HA_COMPOSE} up -d --no-deps admin-ui
fi

echo "PASS apply-pr17b-ai-usage"
