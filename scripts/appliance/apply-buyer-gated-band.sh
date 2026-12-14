#!/usr/bin/env bash
# ForceCommand-safe: hot-patch buyer-gated A–C modules onto live sidecars.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/config.py
  app/main.py
  app/m3/opa_client.py
  app/m3/rego_preview.py
  app/m3/routes.py
  app/correlation/routes.py
  app/webhooks/notify.py
  app/webhooks/inbound.py
  app/webhooks/__init__.py
  app/security_packs/__init__.py
  app/security_packs/service.py
  app/security_packs/routes.py
  app/integrations/soar_inbound_routes.py
)

echo "==> docker cp buyer-gated modules"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "skip missing $c"
    continue
  fi
  docker exec "$c" mkdir -p \
    /app/app/m3 /app/app/webhooks /app/app/security_packs /app/app/integrations /app/app/correlation
  for rel in "${FILES[@]}"; do
    src="${ROOT}/sidecar/${rel}"
    [[ -f "$src" ]] || { echo "MISSING $src" >&2; exit 1; }
    docker cp "$src" "${c}:/app/${rel}"
  done
  echo "copied -> $c"
done

echo "==> restart sidecars"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if docker ps --format '{{.Names}}' | grep -qx "$c"; then
    docker restart "$c" >/dev/null
  fi
done

echo "==> wait /ready"
for i in $(seq 1 90); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready"; then
    echo "ready (${i})"
    break
  fi
  sleep 1
done
curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || { echo "FAIL: sidecar not ready"; exit 1; }

if [[ "${BG_SKIP_ADMIN_UI:-1}" == "1" ]]; then
  echo "SKIP admin-ui (source grepped by verifies)"
else
  echo "==> optional admin-ui note: rebuild separately if needed"
fi
echo "PASS apply-buyer-gated-band"
