#!/usr/bin/env bash
# ForceCommand-safe: enable FF_SHADOW_IT_POLISH via recreate (no env FOO= SSH prefix).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export FF_SHADOW_IT_POLISH=true
exec ./scripts/appliance/sidecar-recreate.sh
