#!/usr/bin/env bash
# Phase 5C: rate limits, DLP tap harnesses, host normalization (extends 5B).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export RUN_PHASE2="${RUN_PHASE2:-1}"
export RUN_PHASE5="${RUN_PHASE5:-1}"
export RUN_PHASE5B="${RUN_PHASE5B:-1}"
export RUN_PHASE5C=1
export RUN_RATE_LIMIT="${RUN_RATE_LIMIT:-1}"
export RUN_DLP_TAP="${RUN_DLP_TAP:-1}"
export RUN_HOST_NORMALIZE="${RUN_HOST_NORMALIZE:-1}"
export LDAP_TEST_USER="${LDAP_TEST_USER:-dev.alice}"
export LDAP_TEST_PASSWORD="${LDAP_TEST_PASSWORD:-Lab!Pass2026#Xk9}"
exec "$ROOT/scripts/appliance/run-lab-qa-manifest.sh"
