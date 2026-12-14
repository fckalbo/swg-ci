#!/usr/bin/env bash
# ForceCommand-safe: F Auditor file buyer polish — enrich audit bundle + Admin preview.
# Lab signature only — not HSM / not WORM / not SIEM replacement.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
# Full m3 tree — recreate from image drops prior docker-cp (e.g. PR17 ai_safe.py)
M3_DIR="${ROOT}/sidecar/app/m3"

echo "==> docker cp F auditor polish (full app/m3) into sidecars"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "skip missing $c"
    continue
  fi
  [[ -d "$M3_DIR" ]] || { echo "MISSING $M3_DIR" >&2; exit 1; }
  docker cp "${M3_DIR}/." "${c}:/app/app/m3/"
  # Keep PR18 hydrate path if present on host (recreate also drops it)
  if [[ -f "${ROOT}/sidecar/app/correlation/hydrate.py" ]]; then
    docker cp "${ROOT}/sidecar/app/correlation/hydrate.py" "${c}:/app/app/correlation/hydrate.py"
    docker cp "${ROOT}/sidecar/app/correlation/routes.py" "${c}:/app/app/correlation/routes.py"
    docker cp "${ROOT}/sidecar/app/correlation/store.py" "${c}:/app/app/correlation/store.py"
    docker cp "${ROOT}/sidecar/app/correlation/worker.py" "${c}:/app/app/correlation/worker.py"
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

echo "==> wait sidecar-a"
for i in $(seq 1 60); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || curl -sf -o /dev/null "http://127.0.0.1:8010/healthz"; then
    echo "sidecar-a ready (${i})"
    break
  fi
  sleep 1
done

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

if [[ "${APPLY_F_ENABLE_FF:-1}" == "1" ]]; then
  echo "==> enable FF_AUDIT_BUNDLE_ENABLED for lab verify"
  export FF_AUDIT_BUNDLE_ENABLED=true
  # Merge into .env so recreate picks it up
  if [[ -f .env ]]; then
    grep -q '^FF_AUDIT_BUNDLE_ENABLED=' .env \
      && sed -i 's/^FF_AUDIT_BUNDLE_ENABLED=.*/FF_AUDIT_BUNDLE_ENABLED=true/' .env \
      || echo 'FF_AUDIT_BUNDLE_ENABLED=true' >> .env
  else
    echo 'FF_AUDIT_BUNDLE_ENABLED=true' > .env
  fi
  "${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d
  # Re-copy after recreate (image may lack polish / PR17 ai_safe until next full build)
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker cp "${M3_DIR}/." "${c}:/app/app/m3/"
    if [[ -f "${ROOT}/sidecar/app/correlation/hydrate.py" ]]; then
      docker cp "${ROOT}/sidecar/app/correlation/hydrate.py" "${c}:/app/app/correlation/hydrate.py"
      docker cp "${ROOT}/sidecar/app/correlation/routes.py" "${c}:/app/app/correlation/routes.py"
      docker cp "${ROOT}/sidecar/app/correlation/store.py" "${c}:/app/app/correlation/store.py"
      docker cp "${ROOT}/sidecar/app/correlation/worker.py" "${c}:/app/app/correlation/worker.py"
    fi
    docker restart "$c" >/dev/null
  done
  for i in $(seq 1 60); do
    if curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || curl -sf -o /dev/null "http://127.0.0.1:8010/healthz"; then
      echo "sidecar-a ready after FF (${i})"
      break
    fi
    sleep 1
  done
fi

echo "==> admin-ui rebuild"
UI_DOCKERFILE=""
[[ -f admin-ui/Dockerfile.prod ]] && UI_DOCKERFILE=admin-ui/Dockerfile.prod
[[ -z "${UI_DOCKERFILE}" && -f admin-ui/Dockerfile ]] && UI_DOCKERFILE=admin-ui/Dockerfile
if [[ -n "${UI_DOCKERFILE}" ]]; then
  docker build -f "${UI_DOCKERFILE}" -t swg-project-admin-ui admin-ui
  "${HA_COMPOSE[@]}" up -d --no-deps admin-ui
else
  echo "WARN: admin-ui Dockerfile missing"
fi

echo "PASS apply-f-auditor-polish"
