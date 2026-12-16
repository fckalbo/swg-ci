#!/usr/bin/env bash
# W4-CI / F-184 / F-146: run-extra-suites.sh must fail a required leg on FAIL or SKIP.
# Acceptance: injected failing child → non-zero; injected skip of a required step → non-zero;
# a pytest skip not on the exact allowlist → non-zero; an allowlisted one → zero.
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

# A case that must fail, and fail on the skip detector (not on something else).
expect_skip_fail() {
  local case_name="$1" why="$2" log
  log="$(mktemp "${TMPDIR:-/tmp}/test-extra-suites.XXXXXX")"
  export AMASTAN_EXTRA_SUITES_SELFTEST_CASE="$case_name"
  if bash "$SCRIPT" >"$log" 2>&1; then
    cat "$log" >&2
    rm -f "$log"
    echo "FAIL: ${case_name}: expected non-zero (${why})" >&2
    exit 1
  fi
  if ! grep -q 'SKIP of a required leg' "$log"; then
    cat "$log" >&2
    rm -f "$log"
    echo "FAIL: ${case_name}: failed, but not on the skip detector" >&2
    exit 1
  fi
  rm -f "$log"
  echo "OK: ${case_name} → non-zero (${why})"
}

# Skip of a required step (harness soft-omit: child exits 0 but prints SKIP:)
expect_skip_fail skip "harness SKIP: line"
# Empty collection of a required leg, each signal alone
expect_skip_fail empty "collected 0 items"
expect_skip_fail no_tests_ran "no tests ran"
# Pytest skips inside a passing required leg fail it unless allowlisted exactly
# (821f87fd had let "1 passed, 1 skipped" through).
expect_skip_fail pytest_mixed_skip "pytest skip with no -rs line"
expect_skip_fail pytest_unlisted_skip "pytest skip not on the allowlist"
expect_skip_fail pytest_allowlisted_reason_other_file "allowlisted reason, other file"
expect_skip_fail pytest_allowlisted_plus_unexplained "one allowlisted skip, summary counts two"

export AMASTAN_EXTRA_SUITES_SELFTEST_CASE=pytest_allowlisted_skip
if ! bash "$SCRIPT"; then
  echo "FAIL: an allowlisted pytest skip (exact file and reason) must not fail a required leg" >&2
  exit 1
fi
echo "OK: allowlisted pytest skip → zero"

# Happy path
export AMASTAN_EXTRA_SUITES_SELFTEST_CASE=pass
if ! bash "$SCRIPT"; then
  echo "FAIL: expected zero when the required leg passes" >&2
  exit 1
fi
echo "OK: passing required leg → zero"

echo "OK: test-run-extra-suites.sh"
