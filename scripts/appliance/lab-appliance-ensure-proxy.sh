#!/usr/bin/env bash
# Post-boot / post-deploy: TLS certs + JWT sync + sidecar health + proxy smoke + repair if needed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

section() { printf '\n==> %s\n' "$1"; }

section "TLS bootstrap"
"${ROOT}/scripts/appliance/ensure-appliance-tls-certs.sh"

SOAK_HOLD="${ROOT}/benchmark-results/gate-c/soak-hold"
if [[ -f "$SOAK_HOLD" ]]; then
  hold_ts="$(cat "$SOAK_HOLD" 2>/dev/null || echo running)"
  hold_epoch="$(date -d "$hold_ts" +%s 2>/dev/null || echo 0)"
  now_epoch="$(date +%s)"
  if [[ "$hold_epoch" -gt 0 && $((now_epoch - hold_epoch)) -lt 86400 ]]; then
    echo "OK: soak hold active ($hold_ts) — skip Wasm sync and proxy repair"
    exit 0
  fi
  echo "WARN: stale soak-hold ($hold_ts) — older than 24h; proceeding with repair" >&2
fi

section "Envoy Wasm policy + classify JWT"
if [[ "${SWG_FORCE_WASM_SYNC:-0}" == "1" ]] || ! curl -sf --max-time 8 -x http://127.0.0.1:80 http://example.com/ >/dev/null 2>&1; then
  if docker ps --format '{{.Names}}' | grep -qx swg-project-sidecar-a-1; then
    "${ROOT}/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" || true
  elif ! grep -q classify_jwt "${ROOT}/config/generated/envoy-a.yaml" 2>/dev/null; then
    "${ROOT}/scripts/load-test/lab-sync-envoy-classify-jwt.sh" || true
  fi
else
  echo "OK: proxy healthy — skip Wasm sync (set SWG_FORCE_WASM_SYNC=1 to force)"
fi

section "Sidecar health"
for i in $(seq 1 30); do
  if curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null 2>&1; then
    echo "OK: sidecar-a healthy (attempt ${i})"
    break
  fi
  sleep 3
done
if ! curl -sf --max-time 5 http://127.0.0.1:8010/health >/dev/null 2>&1; then
  echo "FAIL: sidecar-a not healthy after 90s — check Redis Sentinel (--profile ha-redundant)" >&2
  exit 1
fi

section "Redis AOF (if master unhealthy)"
"${ROOT}/scripts/appliance/repair-redis-aof.sh" 2>/dev/null || true

section "Proxy smoke / repair"
"${ROOT}/scripts/appliance/repair-envoy-proxy.sh"

section "Appliance health summary"
export SIDECAR_URL=http://127.0.0.1:8010
export ENVOY_PROXY_URL=http://127.0.0.1:80
export ENVOY_LAN_PROXY_URL=http://192.168.122.79:80
"${ROOT}/scripts/appliance/verify-appliance-health.sh" --exit-on-fail
