#!/usr/bin/env bash
# Suites local CI lacks (F-184): tests/scripts, the regression self-test, the AI-guard harness.
# The CTO's gates call this now; the founder adds it to local-ci.sh in Wave 4 (F-146 / decision 5).
# Required legs: FAIL or SKIP → non-zero. Missing required files → FAIL (never soft-omit).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# Long suite parts (regression self-test); lib default 300s is too short for the 10th suite.
RUN_CAPPED_TIMEOUT_SEC="${RUN_CAPPED_TIMEOUT_SEC:-1800}"
export RUN_CAPPED_TIMEOUT_SEC

# shellcheck disable=SC1091
source "${ROOT}/scripts/ci/lib-run-capped.sh"

PASS=0
FAIL=0

# Prefer a venv when present; otherwise the system interpreter (gates set their own).
PY="${AMASTAN_PYTEST_PYTHON:-python3}"
if [[ -x /home/odinzero/vm-work/ci/sidecar-venv/bin/python ]]; then
  PY=/home/odinzero/vm-work/ci/sidecar-venv/bin/python
elif [[ -n ${VIRTUAL_ENV:-} && -x ${VIRTUAL_ENV}/bin/python ]]; then
  PY="${VIRTUAL_ENV}/bin/python"
fi

# True when captured output shows skip of a *required* leg/step (not ordinary optional pytest skips).
_output_shows_skip() {
  local out="$1"
  # Required-leg only: harness soft-omit ("SKIP: …"), empty collection.
  # Do NOT match ordinary pytest summaries like "1 passed, 1 skipped" (rc=0 optional skips).
  grep -qiE 'SKIP: |no tests ran|collected 0 items' "$out"
}

run_required_part() {
  local name="$1"
  shift
  local out rc
  out="$(mktemp "${TMPDIR:-/tmp}/extra-suites.XXXXXX")"
  echo ""
  echo "======== ${name} (required) ========"
  set +e
  run_capped "${name}" "$@" >"$out" 2>&1
  rc=$?
  set -e
  cat "$out"
  if [[ "${rc}" -ne 0 ]]; then
    echo "FAIL: ${name}" >&2
    FAIL=$((FAIL + 1))
    rm -f "$out"
    return 0
  fi
  if _output_shows_skip "$out"; then
    echo "FAIL: ${name}: SKIP of a required leg (SKIP=FAIL for run-extra-suites)" >&2
    FAIL=$((FAIL + 1))
    rm -f "$out"
    return 0
  fi
  echo "PASS: ${name}"
  PASS=$((PASS + 1))
  rm -f "$out"
}

# --- Self-test fixture (scripts/ci/test-run-extra-suites.sh); not used in real suite runs. ---
if [[ "${AMASTAN_EXTRA_SUITES_SELFTEST:-}" == "1" ]]; then
  case "${AMASTAN_EXTRA_SUITES_SELFTEST_CASE:-}" in
    fail)
      run_required_part "selftest fail" bash -c 'echo FAIL: injected; exit 1'
      ;;
    skip)
      run_required_part "selftest skip" bash -c 'echo "SKIP: injected required step"; exit 0'
      ;;
    empty)
      # Empty collection of a required leg (pytest collected nothing).
      run_required_part "selftest empty" bash -c 'echo "collected 0 items"; echo "no tests ran in 0.01s"; exit 0'
      ;;
    pytest_mixed_skip)
      # Ordinary optional pytest skip inside an otherwise-passing required leg (must NOT fail).
      run_required_part "selftest pytest mixed skip" bash -c \
        'echo "test_a PASSED"; echo "test_b SKIPPED"; echo "1 passed, 1 skipped in 0.12s"; exit 0'
      ;;
    pass)
      run_required_part "selftest pass" bash -c 'echo OK: injected; exit 0'
      ;;
    *)
      echo "FAIL: set AMASTAN_EXTRA_SUITES_SELFTEST_CASE=fail|skip|empty|pytest_mixed_skip|pass" >&2
      exit 2
      ;;
  esac
  echo ""
  echo "======== summary ========"
  echo "PASS parts: ${PASS}"
  echo "FAIL parts: ${FAIL}"
  if [[ "${FAIL}" -ne 0 ]]; then
    exit 1
  fi
  echo "OK: run-extra-suites.sh (selftest)"
  exit 0
fi

# --- Required legs ---
# test_goblin_compose_locks.py needs the merged compose config and appliance env its wrapper renders
# (GOBLIN_COMPOSE_LOCKS_JSON / GOBLIN_APPLIANCE_ENV): run it through the wrapper, never bare (it errors).
run_required_part "tests/scripts (pytest)" \
  env PYTHONDONTWRITEBYTECODE=1 "$PY" -m pytest tests/scripts -q -p no:cacheprovider -o addopts= --tb=line \
  --ignore=tests/scripts/test_goblin_compose_locks.py

run_required_part "goblin compose locks" bash scripts/goblin/test-compose-locks.sh

REGRESSION_SELFTEST="tests/productization/vm/test_audit_regressions_selftest.py"
if [[ ! -f "${REGRESSION_SELFTEST}" ]]; then
  echo "FAIL: missing required regression self-test: ${REGRESSION_SELFTEST}" >&2
  FAIL=$((FAIL + 1))
else
  run_required_part "regression self-test" \
    env PYTHONDONTWRITEBYTECODE=1 "$PY" -m pytest \
    "${REGRESSION_SELFTEST}" -q -p no:cacheprovider -o addopts= --tb=line
fi

AI_GUARD_HARNESS="tests/productization/vm/test_ai_guard_image_selftest.sh"
AI_GUARD_COMPOSE="scripts/ci/test-ai-guard-compose.sh"
if [[ -x "${AI_GUARD_HARNESS}" ]]; then
  run_required_part "AI-guard harness self-test" bash "${AI_GUARD_HARNESS}"
elif [[ -x "${AI_GUARD_COMPOSE}" ]]; then
  run_required_part "AI-guard compose" bash "${AI_GUARD_COMPOSE}"
else
  echo "FAIL: missing required AI-guard harness (${AI_GUARD_HARNESS} or ${AI_GUARD_COMPOSE})" >&2
  FAIL=$((FAIL + 1))
fi

echo ""
echo "======== summary ========"
echo "PASS parts: ${PASS}"
echo "FAIL parts: ${FAIL}"
if [[ "${FAIL}" -ne 0 ]]; then
  exit 1
fi
echo "OK: run-extra-suites.sh"
