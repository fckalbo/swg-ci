#!/usr/bin/env bash
# Rebuild edge policy snapshot via sidecar API (Redis must be live in gunicorn workers).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
PATCH="${1:-1}"

mint_jwt() {
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub edge-policy-rebuild \
    --tenant_id global \
    --roles policy_editor,auditor \
    --exp_minutes 30 \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n 1
}

echo "==> Sidecar health"
curl -sf "${SIDECAR_URL}/health" >/dev/null

ADMIN_JWT="$(mint_jwt)"
[[ -n "$ADMIN_JWT" ]] || { echo "ERROR: could not mint admin JWT" >&2; exit 1; }

echo "==> Edge policy snapshot rebuild (sync)"
RESP="$(curl -sf -X POST "${SIDECAR_URL}/admin/edge-policy/rebuild?sync=true" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")")"
echo "$RESP" | python3 -m json.tool | head -40

REASON="$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("reason",""))' <<<"$RESP")"
if [[ "$REASON" == "empty_redis_read" ]]; then
  echo "ERROR: empty_redis_read — sidecar Redis client may be down; check /health and redis connectivity" >&2
  exit 1
fi

if [[ "$PATCH" == "1" ]]; then
  echo "==> Patch Envoy Wasm config"
  ROOT="$ROOT" bash "$ROOT/scripts/runtime/patch-envoy-wasm-plugin-config.sh"
  echo "==> Restart Envoy"
  docker compose -p swg-project \
    -f docker-compose.yml -f docker-compose.no-gpu.local.yml \
    -f docker-compose.lab-appliance.yml \
    --profile appliance restart envoy-a envoy-b
  sleep 12
  docker logs swg-project-envoy-a-1 2>&1 | grep "Loaded plugin policy bundle" | tail -1
fi

python3 - <<'PY'
import json
from pathlib import Path
p = Path("config/generated/wasm_plugin_config.json")
inner = json.loads(json.loads(p.read_text())["policy_bundle"])
print("bloom_bits", inner.get("bloom_bits"))
print("allow_bloom_b64 len", len(inner.get("allow_bloom_b64","")))
print("block_bloom_b64 len", len(inner.get("block_bloom_b64","")))
PY
