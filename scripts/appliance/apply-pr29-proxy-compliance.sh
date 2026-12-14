#!/usr/bin/env bash
# ForceCommand-safe: PR29 proxy compliance visibility. No agent / Wasm / dlp-worker.
# Signal only — not bypass prevention.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

for arg in "$@"; do
  case "$arg" in
    --enable-ff) APPLY_PR29_ENABLE_FF=1 ;;
    --skip-admin-ui) PR29_SKIP_ADMIN_UI=1 ;;
  esac
done

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)

copy_pr29() {
  local c="$1"
  docker exec "$c" mkdir -p /app/app/proxy_compliance /app/app/webhooks
  docker cp "${ROOT}/sidecar/app/proxy_compliance/." "${c}:/app/app/proxy_compliance/"
  docker cp "${ROOT}/sidecar/app/config.py" "${c}:/app/app/config.py"
  docker cp "${ROOT}/sidecar/app/main.py" "${c}:/app/app/main.py"
  docker cp "${ROOT}/sidecar/app/webhooks/notify.py" "${c}:/app/app/webhooks/notify.py" 2>/dev/null || true
  echo "copied -> $c"
}

if [[ "${APPLY_PR29_ENABLE_FF:-0}" == "1" ]]; then
  export FF_PROXY_COMPLIANCE_VISIBILITY=true
  ./scripts/appliance/sidecar-recreate.sh
fi

for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" || continue
  copy_pr29 "$c"
  docker restart "$c" >/dev/null || true
done

for i in $(seq 1 60); do
  curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && { echo "ready (${i})"; break; }
  sleep 1
done
curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || { echo "FAIL: not ready"; exit 1; }

# Ensure recreate hot-patch list includes proxy_compliance
if ! grep -q 'proxy_compliance' scripts/appliance/sidecar-recreate.sh; then
  echo "WARN: sidecar-recreate.sh missing proxy_compliance in HOT_PATCH (verify will note)"
fi

if [[ "${PR29_SKIP_ADMIN_UI:-0}" != "1" ]] && [[ -f admin-ui/Dockerfile.prod ]]; then
  HA_COMPOSE=(
    docker compose -p swg-project
    -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml
    -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml
    -f docker-compose.lab-appliance.yml
    --profile appliance --profile ha --profile ha-redundant --profile email
  )
  docker build -f admin-ui/Dockerfile.prod -t swg-project-admin-ui admin-ui
  "${HA_COMPOSE[@]}" up -d --no-deps admin-ui
fi

echo "PASS apply-pr29-proxy-compliance"
