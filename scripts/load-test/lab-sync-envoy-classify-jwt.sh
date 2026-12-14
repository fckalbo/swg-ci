#!/usr/bin/env bash
# Generate a long-lived swg-classify service JWT and patch it into Envoy Wasm plugin config.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

WASM_CONFIG="${WASM_CONFIG:-$ROOT/config/generated/wasm_plugin_config.json}"
EXP_MINUTES="${CLASSIFY_JWT_EXP_MINUTES:-525600}"  # ~1 year
SUB="${CLASSIFY_JWT_SUB:-envoy-wasm}"
TENANT="${CLASSIFY_JWT_TENANT:-global}"

if [[ ! -f "$WASM_CONFIG" ]]; then
  echo "ERROR: wasm_plugin_config.json not found: $WASM_CONFIG" >&2
  exit 1
fi

section() { printf '\n==> %s\n' "$1"; }

section "Generate classify service JWT (aud=swg-classify, sub=${SUB})"
TOKEN="$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub "$SUB" \
    --tenant_id "$TENANT" \
    --audience swg-classify \
    --exp_minutes "$EXP_MINUTES" 2>/dev/null | tail -1
)"
if [[ -z "$TOKEN" || "$TOKEN" == *"ERROR"* ]]; then
  echo "ERROR: failed to generate classify JWT" >&2
  exit 1
fi
echo "OK: JWT generated (${#TOKEN} chars, exp_minutes=${EXP_MINUTES})"

section "Merge classify_jwt into ${WASM_CONFIG}"
PYTHONPATH="${ROOT}/sidecar${PYTHONPATH:+:${PYTHONPATH}}" python3 - "$WASM_CONFIG" "$TOKEN" <<'PY'
import json
import sys
from pathlib import Path

from app.wasm_yaml_compact import compact_wasm_payload_for_envoy_yaml

path = Path(sys.argv[1])
token = sys.argv[2].strip()
cfg = json.loads(path.read_text(encoding="utf-8"))
cfg["classify_jwt"] = token
cfg = compact_wasm_payload_for_envoy_yaml(cfg)
path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
print(f"OK: classify_jwt set in {path}")
PY

section "Patch Envoy YAML and restart"
"$ROOT/scripts/runtime/patch-envoy-wasm-plugin-config.sh" "$WASM_CONFIG"

echo ""
echo "Done. Verify: docker logs swg-project-envoy-a-1 2>&1 | grep -i 'Wasm policy' | tail -3"
