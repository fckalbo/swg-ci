#!/usr/bin/env bash
# Phase 5B: LDAP, chaos-light, observability deep, Goblin RBI, ML phase gate.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export RUN_PHASE2="${RUN_PHASE2:-1}"
export RUN_PHASE5="${RUN_PHASE5:-1}"
export RUN_PHASE5B=1
export LDAP_TEST_USER="${LDAP_TEST_USER:-dev.alice}"
export LDAP_TEST_PASSWORD="${LDAP_TEST_PASSWORD:-Lab!Pass2026#Xk9}"
exec "$ROOT/scripts/appliance/run-lab-qa-manifest.sh"
