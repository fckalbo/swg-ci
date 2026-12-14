#!/usr/bin/env bash
# ForceCommand-safe wrapper: deploy with dirty tree (lab rsync without git pull).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export SWG_ALLOW_DIRTY_DEPLOY=1
exec "${ROOT}/scripts/appliance/deploy-lab-appliance-ha.sh" "$@"
