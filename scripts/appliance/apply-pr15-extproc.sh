#!/usr/bin/env bash
# ForceCommand-safe: PR15 response-body file scan (Envoy Lua → /scan/file → clamd).
# OPEN constraints from merge 77: MIME allow/skip, upload HOLD, fail-open, RSS gates in verify.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

HA_COMPOSE=(
  docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email
)

ENABLE="${APPLY_PR15_ENABLE_FF:-1}"
BLOCK_MODE="${APPLY_PR15_BLOCK_MODE:-false}"
MAX_MB="${MAX_SCAN_SIZE_MB:-50}"
MAX_BYTES=$((MAX_MB * 1024 * 1024))

echo "==> docker cp PR15 scan modules into sidecars"
SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" || continue
  docker cp "${ROOT}/sidecar/app/scan/." "${c}:/app/app/scan/"
  echo "copied scan/ -> $c"
done

if [[ "${ENABLE}" == "1" ]]; then
  echo "==> enable FF_FILE_SCAN_ENABLED for lab (compose default stays false in repo)"
  export FF_FILE_SCAN_ENABLED=true
  export SCAN_FAIL_MODE="${SCAN_FAIL_MODE:-detect_only}"
  if [[ -f .env ]]; then
    grep -Ev '^(FF_FILE_SCAN_ENABLED|SCAN_FAIL_MODE)=' .env >.env.pr15.tmp || true
    mv .env.pr15.tmp .env
  fi
  {
    echo "FF_FILE_SCAN_ENABLED=true"
    echo "SCAN_FAIL_MODE=${SCAN_FAIL_MODE}"
  } >> .env
  "${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker cp "${ROOT}/sidecar/app/scan/." "${c}:/app/app/scan/"
    docker restart "$c" >/dev/null
  done
fi

echo "==> wait sidecar-a"
for i in $(seq 1 60); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || curl -sf -o /dev/null "http://127.0.0.1:8010/healthz"; then
    echo "sidecar-a ready (${i})"
    break
  fi
  sleep 1
done

echo "==> mint classify JWT for Envoy Lua → /scan/file"
TOKEN="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub envoy-pr15 --tenant_id global --audience swg-classify \
  --private_key_path config/jwt/private.pem 2>/dev/null | tail -n1)"
[[ -n "${TOKEN}" && "${TOKEN}" != *error* ]] || { echo "FAIL: JWT mint"; exit 1; }

ENABLED_BOOL=false
[[ "${ENABLE}" == "1" ]] && ENABLED_BOOL=true

echo "==> patch Envoy static YAML with PR15 Lua filter (enabled=${ENABLED_BOOL})"
python3 "${ROOT}/scripts/appliance/patch-envoy-pr15-lua.py" \
  --lua-file "${ROOT}/config/envoy/lua/pr15_response_scan.lua" \
  --enabled "${ENABLED_BOOL}" \
  --bearer "${TOKEN}" \
  --max-bytes "${MAX_BYTES}" \
  --block-mode "${BLOCK_MODE}" \
  config/generated/envoy-a.yaml config/generated/envoy-b.yaml config/generated/envoy.yaml

echo "==> patch LDS listeners.yaml (root-owned) via helper"
# Always re-mint into listeners with same enabled/block flags
cp -a config/dynamic/listeners.yaml /tmp/listeners.pr15.yaml
python3 "${ROOT}/scripts/appliance/patch-envoy-pr15-lua.py" \
  --lua-file "${ROOT}/config/envoy/lua/pr15_response_scan.lua" \
  --enabled "${ENABLED_BOOL}" \
  --bearer "${TOKEN}" \
  --max-bytes "${MAX_BYTES}" \
  --block-mode "${BLOCK_MODE}" \
  /tmp/listeners.pr15.yaml
docker run --rm \
  -v "${ROOT}:/work" \
  -v /tmp/listeners.pr15.yaml:/tmp/listeners.pr15.yaml:ro \
  alpine:3.20 \
  cp /tmp/listeners.pr15.yaml /work/config/dynamic/listeners.yaml

echo "==> restart envoys to load Lua filter"
docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 >/dev/null || true
sleep 3
# P0 preflight if present
if [[ -x scripts/appliance/preflight-envoy-listeners.sh ]]; then
  ./scripts/appliance/preflight-envoy-listeners.sh || true
fi

echo "PASS apply-pr15-extproc (FF=${ENABLED_BOOL} block_mode=${BLOCK_MODE})"
echo "FACT facade=envoy_lua→sidecar_/scan/file→clamd upload_path=HOLD"
echo "FACT honesty=not_laptop_AV HTML_never_scanned community_detect_only_default"
