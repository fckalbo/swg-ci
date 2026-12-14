#!/usr/bin/env bash
# ForceCommand-safe: lighter rebuild for demo-honesty slices (avoid full 4-sidecar OOM).
# Rebuilds sidecar-a + dlp-worker + dlp-engine + admin-ui only.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

./scripts/appliance/ensure-admin-dev-password-env.sh

if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
fi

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

SKIP_ADMIN_UI="${SKIP_ADMIN_UI:-0}"
BUILD_TARGETS=(sidecar-a dlp-worker dlp-engine)
RECREATE_TARGETS=(sidecar-a dlp-worker dlp-engine)
if [[ "${SKIP_ADMIN_UI}" != "1" ]]; then
  BUILD_TARGETS+=(admin-ui)
  RECREATE_TARGETS+=(admin-ui)
fi

echo "==> build ${BUILD_TARGETS[*]}"
"${HA_COMPOSE[@]}" build "${BUILD_TARGETS[@]}"

echo "==> recreate ${RECREATE_TARGETS[*]}"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate "${RECREATE_TARGETS[@]}"

echo "==> wait healthy"
for i in $(seq 1 40); do
  if curl -fsS -o /dev/null --max-time 3 http://127.0.0.1:8010/readyz; then
    if [[ "${SKIP_ADMIN_UI}" == "1" ]] || curl -fsS -o /dev/null --max-time 3 http://127.0.0.1:8080/; then
      echo "OK: sidecar :8010 responding (attempt $i)"
      break
    fi
  fi
  sleep 3
done

echo "==> env smoke"
docker exec swg-project-sidecar-a-1 printenv DLP_EVIDENCE_MINIO_ENDPOINT DLP_ENGINE_URL DLP_ENGINE_CLASSIFY DLP_WORKER_EXTERNAL 2>/dev/null || true
docker exec swg-project-dlp-worker-1 printenv DLP_EVIDENCE_MINIO_ENDPOINT 2>/dev/null || true
docker exec swg-project-dlp-engine-1 curl -fsS --max-time 3 http://127.0.0.1:8000/ready 2>/dev/null || true

echo "deploy-dlp-demo-honesty: done"
