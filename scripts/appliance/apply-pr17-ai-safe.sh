#!/usr/bin/env bash
# ForceCommand-safe: copy PR17 sidecar/Admin sources into live containers + recreate with FF env.
# Does not claim full SaaS API CASB. Default FF_CASB_AI_SAFE remains false unless lab opts in.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/config.py
  app/m3/ai_safe.py
  app/m3/casb.py
  app/m3/routes.py
  app/honesty/routes.py
  app/analytics/shadow_catalog.py
  app/routes/shadow_it.py
)

echo "==> docker cp PR17 python into sidecars"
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
    # Image layout: /app/app/...
    docker cp "$src" "${c}:/app/${rel}"
  done
  echo "copied -> $c"
done

echo "==> restart sidecars to reload modules"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker restart "$c" >/dev/null
done

echo "==> wait sidecar-a :8010"
for i in $(seq 1 40); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || curl -sf -o /dev/null "http://127.0.0.1:8010/healthz"; then
    echo "sidecar-a ready (${i})"
    break
  fi
  sleep 1
done

echo "==> optional: enable FF_CASB_AI_SAFE for lab verify (compose recreate)"
# Recreate only if APPLY_PR17_ENABLE_FF=1 — keeps Community default off otherwise.
if [[ "${APPLY_PR17_ENABLE_FF:-0}" == "1" ]]; then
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
  sleep 5
fi

echo "==> admin-ui: rebuild static if Dockerfile present (best-effort)"
if docker ps --format '{{.Names}}' | grep -qx swg-project-admin-ui-1; then
  # Prefer image rebuild from tree; fall back to note
  if [[ -f admin-ui/Dockerfile ]]; then
    docker compose -p swg-project -f docker-compose.yml -f docker-compose.lab-appliance.yml \
      --profile appliance build admin-ui 2>/dev/null \
      && docker compose -p swg-project -f docker-compose.yml -f docker-compose.lab-appliance.yml \
        --profile appliance up -d --no-deps admin-ui \
      || echo "WARN: admin-ui rebuild skipped (compose profiles may differ)"
  fi
fi

echo "PASS apply-pr17-ai-safe"
