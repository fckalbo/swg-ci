#!/usr/bin/env bash
# ForceCommand-safe: hot-patch PR26 webhook notify (+ optional FF). No agent/dlp-worker.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/config.py
  app/main.py
  app/correlation/store.py
  app/correlation/routes.py
  app/correlation/email_pack.py
  app/correlation/hydrate.py
  app/integrations/email_emitter.py
  app/integrations/routes.py
  app/integrations/email_ingest_routes.py
  app/webhooks/__init__.py
  app/webhooks/notify.py
  app/phish/service.py
  app/phish/routes.py
)

copy_pr26() {
  local c="$1"
  docker exec "$c" mkdir -p /app/app/webhooks /app/app/integrations /app/app/correlation /app/app/phish
  for rel in "${FILES[@]}"; do
    [[ -f "${ROOT}/sidecar/${rel}" ]] || continue
    docker cp "${ROOT}/sidecar/${rel}" "${c}:/app/${rel}"
  done
  if [[ -f "${ROOT}/sidecar/app/phish/__init__.py" ]]; then
    docker cp "${ROOT}/sidecar/app/phish/__init__.py" "${c}:/app/app/phish/__init__.py"
  else
    docker exec "$c" sh -c 'echo "# phish package" > /app/app/phish/__init__.py'
  fi
  echo "copied -> $c"
}

if [[ "${APPLY_PR26_ENABLE_FF:-0}" == "1" ]]; then
  export FF_WEBHOOK_NOTIFY=true
  # Keep email emitter FF if already on for counter addendum checks
  export FF_EMAIL_LINK_EMITTER="${FF_EMAIL_LINK_EMITTER:-true}"
  ./scripts/appliance/sidecar-recreate.sh
else
  echo "==> docker cp PR26 into sidecars"
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker ps --format '{{.Names}}' | grep -qx "$c" || { echo "skip $c"; continue; }
    copy_pr26 "$c"
  done
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker ps --format '{{.Names}}' | grep -qx "$c" && docker restart "$c" >/dev/null || true
  done
  for i in $(seq 1 60); do
    curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && { echo "sidecar-a ready (${i})"; break; }
    sleep 1
  done
fi

curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || { echo "FAIL: sidecar not ready"; exit 1; }
echo "PASS apply-pr26-soar-webhooks"
