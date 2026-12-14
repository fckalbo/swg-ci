#!/usr/bin/env bash
# ForceCommand-safe: recreate sidecars then restore hot-patched modules so /ready stays 200.
# Docs: docs/ops/sidecar-recreate.md — not tribal verify-preamble only.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

# Modules that live outside the image after prior PRs (must restore after recreate).
HOT_PATCH=(
  app/config.py
  app/main.py
  app/correlation/store.py
  app/correlation/email_pack.py
  app/correlation/hydrate.py
  app/correlation/routes.py
  app/integrations/routes.py
  app/integrations/email_emitter.py
  app/integrations/email_ingest_routes.py
  app/webhooks/__init__.py
  app/webhooks/notify.py
  app/webhooks/inbound.py
  app/phish/service.py
  app/phish/routes.py
  app/m3/__init__.py
  app/m3/packs.py
  app/m3/casb.py
  app/m3/routes.py
  app/m3/ai_safe.py
  app/m3/rego_preview.py
  app/m3/opa_client.py
  app/security_packs/__init__.py
  app/security_packs/service.py
  app/security_packs/routes.py
  app/integrations/soar_inbound_routes.py
  app/dns/admin_routes.py
  app/dns/store.py
  app/dns/routes.py
  app/ztna/__init__.py
  app/ztna/store.py
  app/ztna/routes.py
  app/ztna/pomerium_client.py
  app/ztna/config_render.py
  app/ztna/metrics.py
  app/intel/service.py
  app/phish/service.py
  app/m3/audit_bundle.py
  app/proxy_compliance/__init__.py
  app/proxy_compliance/service.py
  app/proxy_compliance/routes.py
  app/identity/__init__.py
  app/identity/team_rules.py
  app/runbooks/__init__.py
  app/runbooks/service.py
  app/runbooks/routes.py
  app/analytics/shadow_polish.py
  app/analytics/shadow_catalog.py
  app/routes/shadow_it.py
  app/routes/dlp_events.py
  app/dlp/cases.py
)

restore_hot_patch() {
  local c="$1"
  docker exec "$c" mkdir -p \
    /app/app/integrations /app/app/correlation /app/app/phish /app/app/webhooks /app/app/m3 \
    /app/app/security_packs \
    /app/app/dns /app/app/proxy_compliance /app/app/identity /app/app/runbooks /app/app/analytics \
    /app/app/routes
  if [[ -d "${ROOT}/config/runbooks" ]]; then
    docker exec "$c" mkdir -p /app/config/runbooks
    docker cp "${ROOT}/config/runbooks/." "${c}:/app/config/runbooks/" || true
  fi
  for rel in "${HOT_PATCH[@]}"; do
    [[ -f "${ROOT}/sidecar/${rel}" ]] || continue
    docker cp "${ROOT}/sidecar/${rel}" "${c}:/app/${rel}"
  done
  if [[ -d "${ROOT}/sidecar/app/proxy_compliance" ]]; then
    docker cp "${ROOT}/sidecar/app/proxy_compliance/." "${c}:/app/app/proxy_compliance/"
  fi
  if [[ -f "${ROOT}/sidecar/app/phish/__init__.py" ]]; then
    docker cp "${ROOT}/sidecar/app/phish/__init__.py" "${c}:/app/app/phish/__init__.py"
  else
    docker exec "$c" sh -c 'echo "# phish package" > /app/app/phish/__init__.py'
  fi
  if [[ -f "${ROOT}/sidecar/app/webhooks/__init__.py" ]]; then
    docker cp "${ROOT}/sidecar/app/webhooks/__init__.py" "${c}:/app/app/webhooks/__init__.py"
  fi
  if [[ -f "${ROOT}/sidecar/app/integrations/__init__.py" ]]; then
    docker cp "${ROOT}/sidecar/app/integrations/__init__.py" "${c}:/app/app/integrations/__init__.py"
  fi
  echo "hot-patch restored -> $c"
}

if [[ "${SIDECAR_RECREATE:-1}" == "1" ]]; then
  echo "==> recreate sidecars (env FF_* from caller exported)"
  "${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d
  sleep 4
fi

echo "==> restore hot-patched modules"
for attempt in 1 2 3 4 5; do
  ok=1
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker ps --format '{{.Names}}' | grep -qx "$c" || { echo "skip $c"; continue; }
    if ! restore_hot_patch "$c"; then
      ok=0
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
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready"; then
    echo "PASS sidecar-recreate ready (${i})"
    exit 0
  fi
  sleep 1
done
echo "FAIL: sidecar /ready not up after recreate+hot-patch" >&2
exit 1
