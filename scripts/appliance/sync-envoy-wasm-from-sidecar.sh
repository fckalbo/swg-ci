#!/usr/bin/env bash
# Copy fresh wasm_plugin_config.json from a sidecar and patch Envoy + listeners.
# Run after edge-policy rebuild or when proxy returns 503 (stale classify_jwt / policy).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SIDECAR_CONTAINER="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
WASM_SRC="/etc/envoy/policy/wasm_plugin_config.json"
WASM_DEST="${ROOT}/config/generated/wasm_plugin_config.json"
PREPARE_ONLY=0

if [[ "${1:-}" == "--prepare-only" ]]; then
  PREPARE_ONLY=1
elif [[ $# -gt 0 ]]; then
  echo "Usage: $0 [--prepare-only]" >&2
  exit 2
fi

section() { printf '\n==> %s\n' "$1"; }

if ! docker ps --format '{{.Names}}' | grep -qx "$SIDECAR_CONTAINER"; then
  echo "ERROR: sidecar container not running: $SIDECAR_CONTAINER" >&2
  exit 1
fi
if ! docker exec "$SIDECAR_CONTAINER" test -s "$WASM_SRC"; then
  echo "ERROR: sidecar Wasm config is missing or empty: ${SIDECAR_CONTAINER}:${WASM_SRC}" >&2
  echo "Wait for the sidecar policy snapshot to be generated, then retry." >&2
  exit 1
fi

section "Copy Wasm plugin config from ${SIDECAR_CONTAINER}"
mkdir -p "${ROOT}/config/generated"
chmod 700 "${ROOT}/config/generated"
if ! docker cp "${SIDECAR_CONTAINER}:${WASM_SRC}" "$WASM_DEST"; then
  echo "ERROR: failed to copy Wasm config from ${SIDECAR_CONTAINER}:${WASM_SRC}" >&2
  exit 1
fi
chmod 600 "$WASM_DEST"

if [[ "${SWG_SKIP_LAB_WASM_DEFAULTS:-0}" == "1" ]]; then
  echo "Skipping lab Wasm defaults for this layout"
else
  section "Merge lab Wasm tap defaults (preserve classify_jwt after JWT step)"
  LAB_DEFAULTS="${ROOT}/config/dynamic/wasm_lab_defaults.json"
  PYTHONPATH="${ROOT}/sidecar${PYTHONPATH:+:${PYTHONPATH}}" python3 - "$WASM_DEST" "$LAB_DEFAULTS" <<'PY'
import json
import sys
from pathlib import Path

from app.wasm_yaml_compact import merge_repo_wasm_extras

wasm_path = Path(sys.argv[1])
defaults_path = Path(sys.argv[2])
cfg = json.loads(wasm_path.read_text(encoding="utf-8"))
defaults = json.loads(defaults_path.read_text(encoding="utf-8")) if defaults_path.is_file() else {}
merged = merge_repo_wasm_extras(cfg, defaults)
# Lab: always apply tap/enforce defaults when sidecar snapshot omitted them.
for key, val in defaults.items():
    if key in ("upload_body_tap", "dlp_tap_redis_stream", "upload_verify_kill", "upload_tap_one_in_n", "verdict_cache_ttl_ms", "enforce", "shadow"):
        merged[key] = val
wasm_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
print(f"OK: merged lab Wasm defaults into {wasm_path}")
PY
fi

section "Merge classify JWT + patch Envoy YAML"
if [[ "${PREPARE_ONLY}" -eq 1 ]]; then
  ENVOY_PATCH_NO_RESTART=1 "${ROOT}/scripts/load-test/lab-sync-envoy-classify-jwt.sh"
  echo "sync-envoy-wasm-from-sidecar: prepared generated configs only"
  exit 0
fi
"${ROOT}/scripts/load-test/lab-sync-envoy-classify-jwt.sh"

section "Restart Envoy A/B + HAProxy"
COMPOSE=(docker compose -p swg-project \
  -f docker-compose.yml \
  -f docker-compose.no-gpu.local.yml \
  -f docker-compose.lab-appliance.yml \
  -f compose/archive/docker-compose.email.yml \
  -f compose/archive/docker-compose.ha-data.yml \
  --profile appliance --profile ha --profile ha-redundant --profile email)
"${COMPOSE[@]}" restart haproxy envoy-a envoy-b 2>/dev/null || \
  docker restart swg-project-haproxy-1 swg-project-envoy-a-1 swg-project-envoy-b-1
sleep 12

# Data-plane address (HAProxy :80/:443 binds only here, never loopback): env, else deploy-written file.
if [[ -z "${SWG_DATA_IP:-}" && -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  SWG_DATA_IP="$(sed -n 's/^SWG_DATA_IP=//p' "${ROOT}/config/dynamic/appliance-lan-ip.env" | tail -1 | tr -d '"'"'"' \r')"
fi
SMOKE_PROXY="${SWG_PROXY:-http://${SWG_DATA_IP:?SWG_DATA_IP unknown (config/dynamic/appliance-lan-ip.env)}:80}"
if curl -sf --max-time 10 -x "${SMOKE_PROXY}" http://example.com/ >/dev/null; then
  echo "OK: proxy allow smoke passed"
else
  echo "WARN: proxy allow smoke failed after Wasm sync (proxy ${SMOKE_PROXY})" >&2
  exit 1
fi

echo "sync-envoy-wasm-from-sidecar: done"
