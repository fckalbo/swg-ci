#!/usr/bin/env bash
# ForceCommand-safe: restore HOT_PATCH without recreate (no env FOO= prefix).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export SIDECAR_RECREATE=0
# Optional: pass --enable-proxy-compliance-ff
for arg in "$@"; do
  case "$arg" in
    --enable-proxy-compliance-ff) export FF_PROXY_COMPLIANCE_VISIBILITY=true ;;
  esac
done
exec ./scripts/appliance/sidecar-recreate.sh
