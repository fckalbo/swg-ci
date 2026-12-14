#!/usr/bin/env bash
# ForceCommand-safe: enable FF_DLP_QUEUE via recreate.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export FF_DLP_QUEUE=true
exec ./scripts/appliance/sidecar-recreate.sh
