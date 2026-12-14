#!/usr/bin/env bash
# ForceCommand-safe: ensure data-plane proxy :80 answers (HAProxy→Envoy).
# Uses restore-envoy-listeners only — never repair-envoy-proxy / TLS bootstrap
# (ca.key often unreadable under ForceCommand).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
PROXY="${ENVOY_LAN_PROXY_URL:-http://${DATA_IP}:80}"

proxy_ok() {
  curl -sf --max-time 8 -x "${PROXY}" http://example.com/ >/dev/null 2>&1
}

if proxy_ok; then
  echo "OK: preflight proxy ${PROXY} -> example.com"
  exit 0
fi

echo "WARN: proxy unhealthy — restore-envoy-listeners.sh"
"${ROOT}/scripts/appliance/restore-envoy-listeners.sh" || true
sleep 3

if proxy_ok; then
  echo "OK: preflight proxy restored ${PROXY}"
  exit 0
fi

echo "FAIL: data-plane :80 still unbound/unhealthy after restore-envoy-listeners (${PROXY})" >&2
echo "HINT: do not auto-run repair-envoy-proxy.sh under ForceCommand (ca.key); use restore-envoy-listeners or breakglass" >&2
exit 1
