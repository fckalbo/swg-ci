#!/usr/bin/env bash
# ForceCommand-safe: hot-patch PR25 email.link emitter (+ optional FF). No agent/dlp-worker.
# Also restores app/phish (main.py imports it; image recreate drops prior hot-patches).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/config.py
  app/main.py
  app/correlation/store.py
  app/correlation/email_pack.py
  app/correlation/hydrate.py
  app/correlation/routes.py
  app/integrations/routes.py
  app/integrations/email_emitter.py
  app/integrations/email_ingest_routes.py
  app/phish/service.py
  app/phish/routes.py
)

copy_pr25() {
  local c="$1"
  docker exec "$c" mkdir -p /app/app/integrations /app/app/correlation /app/app/phish
  for rel in "${FILES[@]}"; do
    [[ -f "${ROOT}/sidecar/${rel}" ]] || continue
    docker cp "${ROOT}/sidecar/${rel}" "${c}:/app/${rel}"
  done
  if [[ -f "${ROOT}/sidecar/app/phish/__init__.py" ]]; then
    docker cp "${ROOT}/sidecar/app/phish/__init__.py" "${c}:/app/app/phish/__init__.py"
  else
    docker exec "$c" sh -c 'echo "# phish package" > /app/app/phish/__init__.py'
  fi
  if [[ -f "${ROOT}/sidecar/app/integrations/__init__.py" ]]; then
    docker cp "${ROOT}/sidecar/app/integrations/__init__.py" "${c}:/app/app/integrations/__init__.py"
  fi
  echo "copied -> $c"
}

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

# If sidecars are crash-looping (missing phish after prior recreate), force recreate first.
need_recreate=0
if [[ "${APPLY_PR25_ENABLE_FF:-0}" == "1" ]]; then
  need_recreate=1
elif ! curl -sf -o /dev/null "http://127.0.0.1:8010/ready"; then
  echo "==> sidecar /ready down — will recreate then restore hot-patches"
  need_recreate=1
fi

if [[ "$need_recreate" == "1" ]]; then
  if [[ "${APPLY_PR25_ENABLE_FF:-0}" == "1" ]]; then
    echo "==> recreate sidecars with FF_EMAIL_LINK_EMITTER=true"
    export FF_EMAIL_LINK_EMITTER=true
  else
    echo "==> recreate sidecars (restore health; keep current FF env)"
  fi
  "${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d
  sleep 4
fi

echo "==> docker cp PR25 (+ phish restore) into sidecars"
for attempt in 1 2 3 4 5; do
  ok=1
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker ps --format '{{.Names}}' | grep -qx "$c" || { echo "skip $c"; continue; }
    if ! copy_pr25 "$c"; then
      ok=0
      echo "WARN: copy failed on $c (attempt $attempt) — waiting"
      sleep 3
    fi
  done
  [[ "$ok" == "1" ]] && break
done

for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" && docker restart "$c" >/dev/null || true
done

for i in $(seq 1 90); do
  curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && { echo "sidecar-a ready (${i})"; break; }
  sleep 1
done
curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || { echo "FAIL: sidecar not ready"; exit 1; }

# Admin UI (nginx/static image may lack /app/src — best-effort only)
if docker ps --format '{{.Names}}' | grep -qx swg-project-admin-ui-1; then
  echo "==> best-effort Admin UI source cp (may no-op on static image)"
  docker exec swg-project-admin-ui-1 mkdir -p /app/src/features/integrations /app/src/pages /app/src/app /app/src/i18n/locales 2>/dev/null || true
  docker cp "${ROOT}/admin-ui/src/features/integrations/EmailEmitterPage.jsx" \
    swg-project-admin-ui-1:/app/src/features/integrations/EmailEmitterPage.jsx 2>/dev/null || true
  docker cp "${ROOT}/admin-ui/src/pages/IntegrationsEmail.jsx" \
    swg-project-admin-ui-1:/app/src/pages/IntegrationsEmail.jsx 2>/dev/null || true
fi

echo "PASS apply-pr25-email-emitter"
