#!/usr/bin/env bash
# ForceCommand-safe: restore HAProxy→Envoy :80 when be_envoy_http shows NOSRV.
# Re-renders dynamic listeners, restarts HAProxy, verifies data-plane PROXY.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

PROXY="$(lab_default_proxy)"
echo "==> repair dataplane envoy proxy $(date -u +%Y-%m-%dT%H:%M:%SZ) PROXY=${PROXY}"

if lab_proxy_preflight "$PROXY"; then
  echo "OK: PROXY already healthy"
  exit 0
fi

echo "==> reload Envoy listeners"
if [[ -x "$ROOT/scripts/runtime/reload-envoy-listeners.sh" ]]; then
  "$ROOT/scripts/runtime/reload-envoy-listeners.sh" || true
else
  echo "WARN: reload-envoy-listeners.sh missing" >&2
fi

echo "==> restart HAProxy (re-resolve envoy-a/b)"
docker restart swg-project-haproxy-1
sleep 4

if lab_proxy_preflight "$PROXY"; then
  echo "PASS: PROXY healthy after repair (${PROXY})"
  exit 0
fi

echo "FAIL: PROXY still unhealthy (${PROXY})" >&2
exit 1
