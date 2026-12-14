#!/usr/bin/env bash
# ForceCommand-safe: deploy HA with dirty tree allowed (M1 PR1 ClamAV + /scan/file).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export SWG_ALLOW_DIRTY_DEPLOY=1
# Enable file scan for lab smoke after clamav is healthy (config default remains false).
export FF_FILE_SCAN_ENABLED="${FF_FILE_SCAN_ENABLED:-true}"
exec ./scripts/appliance/deploy-lab-appliance-ha.sh
