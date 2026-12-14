#!/usr/bin/env bash
# Add Cursor IDE domains to global SNI bypass (TCP passthrough, no MITM/classify).
# Requires sidecar up and admin JWT. Reloads Envoy listeners when configured.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"

CURSOR_DOMAINS=(
  api2.cursor.sh
  cursor.sh
  authenticate.cursor.sh
  authenticator.cursor.sh
  marketplace.cursorapi.com
  cursor-cdn.com
)

section() { printf '\n==> %s\n' "$1"; }

mint_jwt() {
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub bypass-cursor-domains \
    --tenant_id global \
    --roles admin \
    --exp_minutes 30 \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n 1
}

section "Mint admin JWT"
ADMIN_JWT="$(mint_jwt)"
if [[ -z "$ADMIN_JWT" ]]; then
  echo "ERROR: failed to mint JWT (check ${JWT_KEY})" >&2
  exit 1
fi

section "Add SNI bypass domains"
for domain in "${CURSOR_DOMAINS[@]}"; do
  echo "Adding ${domain}..."
  curl -fsS -X POST "${SIDECAR_URL}/admin/network/sni-bypass" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"${domain}\"}" \
    | python3 -m json.tool
done

section "Reload Envoy listeners (if LISTENERS_YAML_PATH configured)"
if [[ -x "$ROOT/scripts/runtime/reload-envoy-listeners.sh" ]]; then
  "$ROOT/scripts/runtime/reload-envoy-listeners.sh" || echo "WARN: listener reload failed (check ENVOY_ADMIN_URLS)"
fi

section "Current bypass list"
curl -fsS "${SIDECAR_URL}/admin/network/sni-bypass" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  | python3 -m json.tool

echo ""
echo "Done. Restart Cursor after bypass is applied. Cursor traffic skips MITM/classify."
