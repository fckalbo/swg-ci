#!/usr/bin/env bash
# ForceCommand-safe: deploy HA with dirty tree allowed (Wave 1/1b lab push).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export SWG_ALLOW_DIRTY_DEPLOY=1
exec ./scripts/appliance/deploy-lab-appliance-ha.sh
