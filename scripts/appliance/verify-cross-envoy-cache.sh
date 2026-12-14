#!/usr/bin/env bash
# SWG-POL-16: both Envoys serve classify traffic; L2 cache is per-Envoy (Phase 6B).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

PROXY="${PROXY:-http://127.0.0.1:80}"
ENVOY_A="${ENVOY_A_CONTAINER:-swg-project-envoy-a-1}"
ENVOY_B="${ENVOY_B_CONTAINER:-swg-project-envoy-b-1}"
HOST_TAG="swg-pol16-$(date +%s)-${RANDOM}"

curl -sf http://127.0.0.1:8010/health >/dev/null || { echo "FAIL: sidecar unhealthy" >&2; exit 1; }

for name in "$ENVOY_A" "$ENVOY_B"; do
  docker ps --format '{{.Names}}' | grep -qx "$name" || {
    echo "SKIP: SWG-POL-16 ${name} not running" >&2
    exit 2
  }
done

fetch_via_direct_envoy() {
  local container="$1"
  local ip
  # HAProxy fronts Envoy with PROXY protocol v2; direct TCP without it resets the connection.
  ip="$(docker inspect -f '{{(index .NetworkSettings.Networks "swg-project_swg-network").IPAddress}}' "$container" 2>/dev/null || true)"
  if [[ -z "$ip" ]]; then
    ip="$(docker inspect -f '{{range $_, $v := .NetworkSettings.Networks}}{{$v.IPAddress}}{{break}}{{end}}' "$container")"
  fi
  curl -s -o /dev/null -w '%{http_code}' --max-time 20 \
    --haproxy-protocol \
    -x "http://${ip}:80" \
    -H "Host: ${HOST_TAG}.cross-envoy.test" \
    "http://example.com/" 2>/dev/null || echo 000
}

code_a="$(fetch_via_direct_envoy "$ENVOY_A")"
code_b="$(fetch_via_direct_envoy "$ENVOY_B")"

# HAProxy path (may hit either Envoy)
code_ha="$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 -x "$PROXY" \
  -H "Host: ${HOST_TAG}-ha.cross-envoy.test" \
  "http://example.com/" 2>/dev/null || echo 000)"

if [[ "$code_a" =~ ^(200|403)$ && "$code_b" =~ ^(200|403)$ && "$code_ha" =~ ^(200|403)$ ]]; then
  echo "PASS: SWG-POL-16 cross-envoy cache (envoy-a=${code_a} envoy-b=${code_b} haproxy=${code_ha})"
  exit 0
fi

echo "FAIL: SWG-POL-16 unexpected codes envoy-a=${code_a} envoy-b=${code_b} haproxy=${code_ha}" >&2
exit 1
