#!/usr/bin/env bash
# W4-CI / F-184 / F-146: run-extra-suites.sh must fail a required leg on FAIL or SKIP.
# Acceptance: injected failing child → non-zero; injected skip of a required step → non-zero.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SCRIPT="${ROOT}/scripts/ci/run-extra-suites.sh"
[[ -x "$SCRIPT" || -f "$SCRIPT" ]] || { echo "FAIL: missing $SCRIPT" >&2; exit 1; }

# --- Contract on the runner source (reproduce F-146 soft-skip of required legs) ---
if ! grep -q 'RUN_CAPPED_TIMEOUT_SEC' "$SCRIPT"; then
  echo "FAIL: run-extra-suites.sh must set RUN_CAPPED_TIMEOUT_SEC for long suite parts" >&2
  exit 1
fi
if ! grep -qE 'skipped|SKIP' "$SCRIPT"; then
  echo "FAIL: run-extra-suites.sh must treat SKIP of a required leg as failure" >&2
  exit 1
fi
if ! grep -q 'required' "$SCRIPT"; then
  echo "FAIL: run-extra-suites.sh must mark legs as required (missing file = fail, not soft-omit)" >&2
  exit 1
fi

# --- Behavioural self-test via fixture hook ---
export AMASTAN_EXTRA_SUITES_SELFTEST=1
export RUN_CAPPED_TIMEOUT_SEC="${RUN_CAPPED_TIMEOUT_SEC:-30}"

# Failing child
export AMASTAN_EXTRA_SUITES_SELFTEST_CASE=fail
if bash "$SCRIPT"; then
  echo "FAIL: expected non-zero when a required leg fails" >&2
  exit 1
fi
echo "OK: failing required leg → non-zero"

# Skip of a required step (harness soft-omit: child exits 0 but prints SKIP:)
export AMASTAN_EXTRA_SUITES_SELFTEST_CASE=skip
if bash "$SCRIPT"; then
  echo "FAIL: expected non-zero when a required leg is skipped" >&2
  exit 1
fi
echo "OK: skipped required leg → non-zero"

# Empty collection of a required leg (collected 0 / no tests ran)
export AMASTAN_EXTRA_SUITES_SELFTEST_CASE=empty
if bash "$SCRIPT"; then
  echo "FAIL: expected non-zero when a required leg collects zero tests" >&2
  exit 1
fi
echo "OK: empty collection of required leg → non-zero"

# Ordinary pytest optional skip inside a passing leg must NOT fail the suite
# (review P1: "1 passed, 1 skipped" must not fire _output_shows_skip).
export AMASTAN_EXTRA_SUITES_SELFTEST_CASE=pytest_mixed_skip
if ! bash "$SCRIPT"; then
  echo "FAIL: ordinary pytest '1 passed, 1 skipped' must not fail a required leg" >&2
  exit 1
fi
echo "OK: 1 passed, 1 skipped → zero (optional skip is not a required-leg skip)"

# Happy path
export AMASTAN_EXTRA_SUITES_SELFTEST_CASE=pass
if ! bash "$SCRIPT"; then
  echo "FAIL: expected zero when the required leg passes" >&2
  exit 1
fi
echo "OK: passing required leg → zero"

echo "OK: test-run-extra-suites.sh"
