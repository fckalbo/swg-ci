#!/usr/bin/env bash
# Phase 6B: data-plane chaos pack (leader lock, Redis, Envoy, Triton, DLP tap extended).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RUN_PHASE2="${RUN_PHASE2:-1}"
export RUN_PHASE5="${RUN_PHASE5:-1}"
export RUN_PHASE5B="${RUN_PHASE5B:-1}"
export RUN_PHASE5C="${RUN_PHASE5C:-1}"
export RUN_PHASE6B=1
export RUN_CHAOS="${RUN_CHAOS:-1}"

set +e
"$ROOT/scripts/appliance/run-lab-qa-manifest.sh"
manifest_rc=$?
set -e

echo "==> Post-Phase6B proxy recovery (chaos may leave Envoy/HAProxy degraded)"
find "$ROOT/scripts" -name '*.sh' -exec chmod +x {} + 2>/dev/null || true
"$ROOT/scripts/appliance/ensure-appliance-tls-certs.sh" 2>/dev/null || true
"$ROOT/scripts/appliance/lab-appliance-ensure-proxy.sh" 2>/dev/null || true
bash "$ROOT/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" 2>/dev/null || true

if curl -sf --max-time 10 -x "${PROXY:-http://127.0.0.1:80}" http://example.com/ >/dev/null; then
  echo "OK: proxy recovered after Phase 6B"
else
  echo "WARN: proxy still unhealthy after Phase 6B recovery" >&2
fi

exit "$manifest_rc"
