#!/usr/bin/env bash
# Phase 5 lab QA: identity gaps, XFF spoof, WinVM ProgramData (see LAB-QA-MANIFEST.md).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export RUN_PHASE2="${RUN_PHASE2:-1}"
export RUN_HA_FAILOVER="${RUN_HA_FAILOVER:-0}"
export RUN_PHASE5=1
exec "$ROOT/scripts/appliance/run-lab-qa-manifest.sh"
