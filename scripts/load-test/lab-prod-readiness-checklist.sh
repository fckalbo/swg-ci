#!/usr/bin/env bash
# Production-readiness checks for lab HA classify path (Phase 5 gate).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PASS=0
FAIL=0

check() {
  local name="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "PASS: ${name}"
    PASS=$((PASS + 1))
  else
    echo "FAIL: ${name}" >&2
    FAIL=$((FAIL + 1))
  fi
}

echo "==> Lab production readiness checklist"

check "ENVIRONMENT=production (sidecar-a)" \
  sh -c 'docker exec swg-project-sidecar-a-1 printenv ENVIRONMENT | grep -qiE "^(production|prod)$"'

check "DEV_MODE=false (sidecar-a)" \
  sh -c 'docker exec swg-project-sidecar-a-1 printenv DEV_MODE | grep -qi "^false$"'

check "METRICS_REQUIRE_AUTH=true" \
  sh -c 'docker exec swg-project-sidecar-a-1 printenv METRICS_REQUIRE_AUTH | grep -qiE "^(true|1|yes)$"'

check "classify_jwt in wasm config" grep -q classify_jwt "$ROOT/config/generated/wasm_plugin_config.json"

check "Wasm upload_verify_kill enabled" grep -q upload_verify_kill "$ROOT/config/generated/wasm_plugin_config.json"

check "Envoy→sidecar pinning (envoy-a)" \
  sh -c 'docker inspect swg-project-envoy-a-1 --format "{{range .Mounts}}{{if eq .Destination \"/etc/envoy/envoy.yaml\"}}{{.Source}}{{end}}{{end}}" | grep -q envoy-a.yaml'

check "Redis Sentinel running" sh -c 'docker ps --format "{{.Names}}" | grep -q redis-sentinel-1'

SIDECAR_MEM_BYTES="$(docker inspect swg-project-sidecar-a-1 --format '{{.HostConfig.Memory}}' 2>/dev/null || echo 0)"
if [[ "${SIDECAR_MEM_BYTES}" -ge 6000000000 ]]; then
  echo "PASS: sidecar-a mem limit >= 6 GiB (${SIDECAR_MEM_BYTES} bytes)"
  PASS=$((PASS + 1))
else
  echo "FAIL: sidecar-a mem limit ${SIDECAR_MEM_BYTES} (< 6 GiB — apply docker-compose.lab-appliance.yml)" >&2
  FAIL=$((FAIL + 1))
fi

TOKEN="$(python3 "$ROOT/scripts/identity/generate_jwt.py" \
  --sub envoy-wasm --tenant_id global --audience swg-classify --exp_minutes 5 2>/dev/null | tail -1 || true)"
if [[ -n "$TOKEN" ]]; then
  check "POST /classify/fast auth" \
    curl -sf --max-time 10 -X POST http://127.0.0.1:8010/classify/fast \
      -H 'Content-Type: application/json' \
      -d "{\"url\":\"http://example.com/\",\"ja3_hash\":\"\",\"method\":\"GET\",\"jwt_token\":\"${TOKEN}\"}"
else
  echo "FAIL: could not mint classify JWT" >&2
  FAIL=$((FAIL + 1))
fi

echo ""
echo "Checklist: ${PASS} passed, ${FAIL} failed"
[[ "$FAIL" -eq 0 ]]
