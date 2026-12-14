#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
echo "== access pages on host =="
ls -la admin-ui/src/features/access/ || { echo "MISSING access features"; exit 1; }
grep -n 'Access Control\|/access/' admin-ui/src/App.jsx admin-ui/src/components/AppLayout.jsx 2>/dev/null | head -20 || \
  grep -rn 'Access Control\|EntitlementsPage\|features/access' admin-ui/src --include='*.jsx' --include='*.js' --include='*.tsx' | head -30
if [[ -f .env ]]; then set -a; source .env || true; set +a; fi
if [[ -f config/sku/active.env ]]; then set -a; source config/sku/active.env || true; set +a; fi
if [[ -z "${ADMIN_DEV_PASSWORD:-}" || -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
  _sc_env="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null || true)"
  if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
    ADMIN_DEV_PASSWORD="$(printf '%s\n' "${_sc_env}" | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
    export ADMIN_DEV_PASSWORD
  fi
  if [[ -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
    ADMIN_PASSWORD_HASH="$(printf '%s\n' "${_sc_env}" | sed -n 's/^ADMIN_PASSWORD_HASH=//p' | head -1 || true)"
    export ADMIN_PASSWORD_HASH
  fi
fi
[[ -n "${ADMIN_DEV_PASSWORD:-}" ]] || { echo "ERROR: ADMIN_DEV_PASSWORD missing"; exit 1; }
# Bust cache
date > admin-ui/.deploy-bust
HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)
echo "==> build admin-ui --no-cache (layer COPY only via bust)"
"${HA_COMPOSE[@]}" build --build-arg CACHEBUST="$(date +%s)" admin-ui
# If still cached, force no-cache
"${HA_COMPOSE[@]}" build --no-cache admin-ui
echo "==> up --no-deps --force-recreate admin-ui"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui
echo "== verify dist has access =="
CID=$(docker create swg-project-admin-ui:latest)
docker cp "$CID:/usr/share/nginx/html" /tmp/admin-ui-html
docker rm -f "$CID" >/dev/null
grep -R -l 'Entitlements\|Access Control\|/access/groups' /tmp/admin-ui-html 2>/dev/null | head -10 || echo "(string search in hashed assets may miss)"
ls /tmp/admin-ui-html/assets 2>/dev/null | head -5
echo "REBUILD_ADMIN_UI_NOCACHE_DONE"
