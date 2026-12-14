#!/usr/bin/env bash
# Legacy test lane (:28080) removed — Phase 9 HA is the single dev+test stack.
#   proxy  → http://127.0.0.1:80  (LAN: http://192.168.122.79:80)
#   sidecar → http://127.0.0.1:8010
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

ACTION="${1:-health}"

case "$ACTION" in
  up|down|ps|status)
    echo "NOTE: Separate test lane removed. Dev and load tests use the HA stack:"
    echo "  Proxy:   http://127.0.0.1:80"
    echo "  Sidecar: http://127.0.0.1:8010"
    echo ""
    docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' \
      | grep -E 'NAMES|swg-project-(haproxy|envoy-a|envoy-b|sidecar-a|sidecar-b|sidecar-c|sidecar-d)' || true
    ;;
  health)
    export SIDECAR_URL=http://127.0.0.1:8010
    export ENVOY_PROXY_URL=http://127.0.0.1:80
    export ENVOY_LAN_PROXY_URL=http://192.168.122.79:80
    ./scripts/appliance/verify-appliance-health.sh
    ;;
  *)
    echo "Usage: $0 {health|status}" >&2
    echo "Legacy 'up|down' removed — run ./scripts/appliance/deploy-lab-appliance-ha.sh" >&2
    exit 1
    ;;
esac
