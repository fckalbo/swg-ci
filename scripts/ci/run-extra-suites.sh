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

# Pytest skips a required leg may report without failing. One element per skip:
#   "<path as pytest -rs prints it>|<exact skip reason>"
# Matched on the file and the whole reason text (not the line number). Each entry needs a
# comment saying why that skip hides no check. Any other skip fails the leg (SKIP=FAIL).
# Empty on purpose: every skip site in these legs guards a check that then does not run (a missing
# tool, image or input, or a live proof without AMASTAN_REQUIRE_LIVE=1), so none is harmless.
ALLOWED_PYTEST_SKIPS=()

# True when captured output shows a skip in a required leg: harness soft-omit ("SKIP: …"),
# empty collection, or a pytest skip ("N skipped" in the summary, "SKIPPED [N] path:line: reason"
# from -rs) that ALLOWED_PYTEST_SKIPS does not name exactly. Skips counted in the summary but not
# explained by allowlisted -rs lines also count, so a leg run without -rs cannot hide one.
_output_shows_skip() {
  local out="$1"
  if grep -qiE 'SKIP: |no tests ran|collected 0 items' "$out"; then
    return 0
  fi
  EXTRA_SUITES_ALLOWED_SKIPS="$(printf '%s\n' ${ALLOWED_PYTEST_SKIPS[@]+"${ALLOWED_PYTEST_SKIPS[@]}"})" \
    awk '
      BEGIN {
        n = split(ENVIRON["EXTRA_SUITES_ALLOWED_SKIPS"], list, "\n")
        for (i = 1; i <= n; i++) if (list[i] != "") ok[list[i]] = 1
        total = 0; allowed = 0; bad = 0
      }
      /^SKIPPED \[[0-9]+\] [^ :]+:[0-9]+: / {
        rest = $0
        sub(/^SKIPPED \[/, "", rest)
        cnt = rest; sub(/\].*$/, "", cnt)
        sub(/^[0-9]+\] /, "", rest)
        path = rest; sub(/:[0-9]+: .*$/, "", path)
        reason = rest; sub(/^[^ :]+:[0-9]+: /, "", reason)
        if ((path "|" reason) in ok) { allowed += cnt }
        else { print "pytest skip not on the allowlist: " $0; bad = 1 }
        next
      }
      tolower($0) ~ /^skipped/ { print "skip line not understood: " $0; bad = 1; next }
      {
        line = tolower($0)
        while (match(line, /[0-9]+ skipped/)) {
          total += substr(line, RSTART, RLENGTH - 8)
          line = substr(line, RSTART + RLENGTH)
        }
      }
      END {
        if (total != allowed) {
          print "pytest reported " total " skipped; allowlisted -rs lines explain " allowed
          bad = 1
        }
        exit (bad ? 0 : 1)
      }
    ' "$out" >&2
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
  # Self-test only: one allowlisted skip, to prove an exact entry passes and nothing else does.
  ALLOWED_PYTEST_SKIPS+=("tests/selftest/test_fixture.py|selftest: allowlisted reason")
  allowed_line='SKIPPED [1] tests/selftest/test_fixture.py:7: selftest: allowlisted reason'
  case "${AMASTAN_EXTRA_SUITES_SELFTEST_CASE:-}" in
    fail)
      run_required_part "selftest fail" bash -c 'echo FAIL: injected; exit 1'
      ;;
    skip)
      run_required_part "selftest skip" bash -c 'echo "SKIP: injected required step"; exit 0'
      ;;
    empty)
      # Empty collection of a required leg (pytest collected nothing).
      run_required_part "selftest empty" bash -c 'echo "collected 0 items"; exit 0'
      ;;
    no_tests_ran)
      run_required_part "selftest no tests ran" bash -c 'echo "no tests ran in 0.01s"; exit 0'
      ;;
    pytest_mixed_skip)
      # Pytest skip inside an otherwise-passing required leg, no -rs line: must fail.
      run_required_part "selftest pytest mixed skip" bash -c \
        'echo "test_a PASSED"; echo "test_b SKIPPED"; echo "1 passed, 1 skipped in 0.12s"; exit 0'
      ;;
    pytest_unlisted_skip)
      # -rs line for a skip that is not on the allowlist: must fail.
      run_required_part "selftest pytest unlisted skip" bash -c \
        'echo "SKIPPED [1] tests/scripts/test_fixture.py:12: docker CLI required for compose config"
         echo "1 passed, 1 skipped in 0.12s"; exit 0'
      ;;
    pytest_allowlisted_skip)
      # Exactly the allowlisted file and reason: passes.
      run_required_part "selftest pytest allowlisted skip" bash -c \
        'echo "$1"; echo "1 passed, 1 skipped in 0.12s"; exit 0' _ "$allowed_line"
      ;;
    pytest_allowlisted_reason_other_file)
      # Allowlisted reason from another file: must fail.
      run_required_part "selftest pytest allowlisted reason other file" bash -c \
        'echo "SKIPPED [1] tests/selftest/test_other.py:7: selftest: allowlisted reason"
         echo "1 passed, 1 skipped in 0.12s"; exit 0'
      ;;
    pytest_allowlisted_plus_unexplained)
      # One allowlisted -rs line, but the summary counts two skips: must fail.
      run_required_part "selftest pytest allowlisted plus unexplained" bash -c \
        'echo "$1"; echo "1 passed, 2 skipped in 0.12s"; exit 0' _ "$allowed_line"
      ;;
    pass)
      run_required_part "selftest pass" bash -c 'echo OK: injected; exit 0'
      ;;
    *)
      echo "FAIL: set AMASTAN_EXTRA_SUITES_SELFTEST_CASE=fail|skip|empty|no_tests_ran|pytest_mixed_skip|pytest_unlisted_skip|pytest_allowlisted_skip|pytest_allowlisted_reason_other_file|pytest_allowlisted_plus_unexplained|pass" >&2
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
  env PYTHONDONTWRITEBYTECODE=1 "$PY" -m pytest tests/scripts -q -rs -p no:cacheprovider -o addopts= --tb=line \
  --ignore=tests/scripts/test_goblin_compose_locks.py

run_required_part "goblin compose locks" bash scripts/goblin/test-compose-locks.sh

REGRESSION_SELFTEST="tests/productization/vm/test_audit_regressions_selftest.py"
if [[ ! -f "${REGRESSION_SELFTEST}" ]]; then
  echo "FAIL: missing required regression self-test: ${REGRESSION_SELFTEST}" >&2
  FAIL=$((FAIL + 1))
else
  run_required_part "regression self-test" \
    env PYTHONDONTWRITEBYTECODE=1 "$PY" -m pytest \
    "${REGRESSION_SELFTEST}" -q -rs -p no:cacheprovider -o addopts= --tb=line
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
