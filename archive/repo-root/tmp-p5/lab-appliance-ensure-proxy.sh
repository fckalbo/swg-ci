#!/usr/bin/env bash
# Post-boot / post-deploy: sidecar health + proxy smoke + repair if needed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

section() { printf '\n==> %s\n' "$1"; }

section "Sidecar health"
for i in $(seq 1 30); do
  if curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null 2>&1; then
    echo "OK: sidecar-a healthy (attempt ${i})"
    break
  fi
  sleep 3
done
curl -sf http://127.0.0.1:8010/health || {
  echo "WARN: sidecar-a not healthy — check Redis Sentinel (--profile ha-redundant)" >&2
}

section "Proxy smoke / repair"
"${ROOT}/scripts/appliance/repair-envoy-proxy.sh"

section "Appliance health summary"
export SIDECAR_URL=http://127.0.0.1:8010
export ENVOY_PROXY_URL=http://127.0.0.1:80
export ENVOY_LAN_PROXY_URL=http://192.168.122.78:80
"${ROOT}/scripts/appliance/verify-appliance-health.sh" --exit-on-fail
