#!/usr/bin/env bash
# Re-render config/dynamic/listeners.yaml from Jinja (includes HTTPS /appeal) via sidecar admin API.
# Avoids sudo on root-owned listeners.yaml when sidecar can write the mounted volume.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
ADMIN_JWT="${ADMIN_JWT:-$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub listeners-reload --tenant_id global \
  --roles superadmin --exp_minutes 30 2>/dev/null | tail -n 1)}"

if [[ -z "$ADMIN_JWT" ]]; then
  echo "ERROR: could not mint admin JWT" >&2
  exit 1
fi

MARKER_DOMAIN="${MARKER_DOMAIN:-listeners-reload.internal}"

echo "==> Trigger listener re-render (POST /admin/network/sni-bypass)"
curl -fsS -X POST "${SIDECAR_URL}/admin/network/sni-bypass" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  -H "Content-Type: application/json" \
  -d "{\"domain\":\"${MARKER_DOMAIN}\"}" >/dev/null

if grep -q 'prefix: "/appeal"' "${ROOT}/config/dynamic/listeners.yaml" 2>/dev/null; then
  echo "OK: listeners.yaml contains /appeal route"
else
  echo "WARN: /appeal not found in listeners.yaml (check sidecar logs / LISTENERS_YAML_PATH)" >&2
fi

echo "==> Envoy drain (best-effort)"
docker compose -p swg-project --profile ha restart envoy-a envoy-b 2>/dev/null || true
deadline=$((SECONDS + 120))
while (( SECONDS < deadline )); do
  if curl -fsS http://127.0.0.1:9901/ready >/dev/null 2>&1 && curl -fsS http://127.0.0.1:9902/ready >/dev/null 2>&1; then
    echo "OK: envoy-a and envoy-b admin /ready"
    break
  fi
  sleep 2
done
echo "Done."
