#!/usr/bin/env bash
# ForceCommand-safe wrapper: apply PR17d with FF_TRAP_WARN_INTERCEPT=true + Lua on.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
APPLY_PR17D_ENABLE_FF=1 exec ./scripts/appliance/apply-pr17d-trap-envoy.sh
