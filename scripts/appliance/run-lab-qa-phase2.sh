#!/usr/bin/env bash
# Phase 2 manifest harnesses (policy, HA, ML, mgmt, observability extensions).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export RUN_HA_FAILOVER="${RUN_HA_FAILOVER:-1}"
export RUN_REDIS_FAILOVER="${RUN_REDIS_FAILOVER:-0}"
export RUN_PHASE2=1
exec "$ROOT/scripts/appliance/run-lab-qa-manifest.sh"
