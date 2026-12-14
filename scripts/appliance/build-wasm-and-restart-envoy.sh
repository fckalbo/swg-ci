#!/usr/bin/env bash
# ForceCommand-safe: optionally rebuild Wasm; always bounce Envoy to remount config/my_wasm_filter.wasm.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
if command -v cargo >/dev/null 2>&1; then
  echo "==> build-wasm-filter"
  make -C "$ROOT" build-wasm-filter || true
else
  echo "==> cargo not on appliance; using existing config/my_wasm_filter.wasm"
  ls -la "${ROOT}/config/my_wasm_filter.wasm"
fi
echo "==> restart envoy-a envoy-b"
docker restart swg-project-envoy-a-1 swg-project-envoy-b-1
echo "build-wasm-and-restart-envoy: done"
