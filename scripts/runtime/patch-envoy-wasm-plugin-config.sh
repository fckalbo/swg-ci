#!/usr/bin/env bash
# Render Envoy configs from tracked templates and the generated Wasm plugin config.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

WASM_CONFIG="${1:-$ROOT/config/generated/wasm_plugin_config.json}"

if [[ ! -f "$WASM_CONFIG" ]]; then
  echo "ERROR: generated wasm_plugin_config.json not found at: $WASM_CONFIG" >&2
  echo "Run the Wasm sync from a healthy sidecar before starting Envoy." >&2
  exit 1
fi

section() { printf '\n==> %s\n' "$1"; }

section "Render generated Envoy configs"
python3 "$ROOT/scripts/runtime/render-envoy-configs.py" --root "$ROOT"

if [[ "${ENVOY_PATCH_NO_RESTART:-}" == "1" || "${ENVOY_PATCH_NO_RESTART:-}" == "true" ]]; then
  echo "OK: generated Envoy configs rendered; restart skipped by ENVOY_PATCH_NO_RESTART"
  exit 0
fi

section "Restart Envoy (HA profile)"
COMPOSE=(docker compose -p swg-project -f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml --profile ha)
if docker ps --format '{{.Names}}' | grep -q 'envoy-a'; then
  if docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 swg-project-haproxy-1 2>/dev/null; then
    sleep 12
    echo "OK: envoy-a envoy-b haproxy restarted (docker restart)"
  elif "${COMPOSE[@]}" restart envoy-a envoy-b haproxy 2>/dev/null; then
    sleep 12
    echo "OK: envoy-a envoy-b haproxy restarted (compose)"
  else
    echo "ERROR: could not restart HA proxy stack" >&2
    exit 1
  fi
else
  echo "WARN: HA Envoy containers not running; generated configs are ready for deployment"
fi

section "Tail Wasm configure logs"
docker logs swg-project-envoy-a-1 2>&1 | grep -E 'Wasm policy|wasm32:|swg_l1_suffix|plugin policy' | tail -15 || true
echo "Done."
