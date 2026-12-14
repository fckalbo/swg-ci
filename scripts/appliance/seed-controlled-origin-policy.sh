#!/usr/bin/env bash
# Seed controlled.lab test domains into Redis whitelist/blocklist, then rebuild edge snapshot.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"

ADMIN_JWT="${ADMIN_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub controlled-origin-seed --tenant_id global --roles policy_editor,admin \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"
[[ -n "$ADMIN_JWT" ]] || { echo "FAIL: no admin JWT" >&2; exit 1; }

whitelist_add() {
  curl -sf -X POST "${SIDECAR}/admin/whitelist/add" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"$1\"}" >/dev/null
  echo "  whitelist + $1"
}

blocklist_add() {
  curl -sf -X POST "${SIDECAR}/admin/blocklist/add" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"$1\"}" >/dev/null
  echo "  blocklist + $1"
}

echo "==> Seed controlled.lab policy domains"
for d in allow-exact.controlled.lab allow-bloom.controlled.lab; do
  whitelist_add "$d"
done
for d in block-exact.controlled.lab block-bloom.controlled.lab block-suffix.controlled.lab; do
  blocklist_add "$d"
done

echo "==> Rebuild edge policy snapshot"
bash "$ROOT/scripts/appliance/rebuild-edge-policy-snapshot.sh"

echo "==> Sync wasm_plugin_config from sidecar"
docker cp swg-project-sidecar-a-1:/etc/envoy/policy/wasm_plugin_config.json "$ROOT/config/generated/wasm_plugin_config.json"
bash "$ROOT/scripts/runtime/patch-envoy-wasm-plugin-config.sh"
docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 >/dev/null
sleep 12
docker logs swg-project-envoy-a-1 2>&1 | grep "Loaded plugin policy bundle" | tail -1

echo "==> Verify Redis membership"
for d in allow-exact.controlled.lab block-bloom.controlled.lab; do
  docker exec swg-project-redis-master-1 redis-cli SISMEMBER "tenant:global:swg:whitelist" "$d" 2>/dev/null || true
  docker exec swg-project-redis-master-1 redis-cli SISMEMBER "tenant:global:swg:blocklist" "$d" 2>/dev/null || true
done

echo "==> Spot probes"
for spec in "allow-exact.controlled.lab:200" "allow-bloom.controlled.lab:200" "unknown-001.controlled.lab:200" "block-bloom.controlled.lab:403"; do
  host="${spec%%:*}"
  want="${spec##*:}"
  got="$(curl -s -o /dev/null -w "%{http_code}" -x http://127.0.0.1:80 --max-time 10 "http://${host}/" || echo 000)"
  echo "  $host -> $got (want $want)"
done

echo "seed-controlled-origin-policy: done"
