#!/usr/bin/env bash
# Suites local CI lacks (F-184): tests/scripts, the regression self-test, the AI-guard harness.
# The CTO's gates call this now; the founder adds it to local-ci.sh in Wave 4.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# shellcheck disable=SC1091
source "${ROOT}/scripts/ci/lib-run-capped.sh"

PASS=0
FAIL=0

run_part() {
  local name="$1"
  shift
  echo ""
  echo "======== ${name} ========"
  if run_capped "${name}" "$@"; then
    echo "PASS: ${name}"
    PASS=$((PASS + 1))
  else
    echo "FAIL: ${name}" >&2
    FAIL=$((FAIL + 1))
  fi
}

# Prefer a venv when present; otherwise the system interpreter (gates set their own).
PY="${AMASTAN_PYTEST_PYTHON:-python3}"
if [[ -x /home/odinzero/vm-work/ci/sidecar-venv/bin/python ]]; then
  PY=/home/odinzero/vm-work/ci/sidecar-venv/bin/python
elif [[ -n ${VIRTUAL_ENV:-} && -x ${VIRTUAL_ENV}/bin/python ]]; then
  PY="${VIRTUAL_ENV}/bin/python"
fi

# test_goblin_compose_locks.py needs the merged compose config and appliance env its wrapper renders
# (GOBLIN_COMPOSE_LOCKS_JSON / GOBLIN_APPLIANCE_ENV): run it through the wrapper, never bare (it errors).
run_part "tests/scripts (pytest)" \
  env PYTHONDONTWRITEBYTECODE=1 "$PY" -m pytest tests/scripts -q -p no:cacheprovider -o addopts= --tb=line \
  --ignore=tests/scripts/test_goblin_compose_locks.py

run_part "goblin compose locks" bash scripts/goblin/test-compose-locks.sh

if [[ -f tests/productization/vm/test_audit_regressions_selftest.py ]]; then
  run_part "regression self-test" \
    env PYTHONDONTWRITEBYTECODE=1 "$PY" -m pytest \
    tests/productization/vm/test_audit_regressions_selftest.py -q -p no:cacheprovider -o addopts= --tb=line
fi

if [[ -x tests/productization/vm/test_ai_guard_image_selftest.sh ]]; then
  run_part "AI-guard harness self-test" bash tests/productization/vm/test_ai_guard_image_selftest.sh
elif [[ -x scripts/ci/test-ai-guard-compose.sh ]]; then
  run_part "AI-guard compose" bash scripts/ci/test-ai-guard-compose.sh
fi

echo ""
echo "======== summary ========"
echo "PASS parts: ${PASS}"
echo "FAIL parts: ${FAIL}"
if [[ "${FAIL}" -ne 0 ]]; then
  exit 1
fi
echo "OK: run-extra-suites.sh"
