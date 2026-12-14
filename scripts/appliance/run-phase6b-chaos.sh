#!/usr/bin/env bash
# Phase 6B chaos orchestrator (alias for manifest phase gate).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec "$ROOT/scripts/appliance/run-lab-qa-phase6b.sh" "$@"
