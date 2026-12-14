#!/usr/bin/env bash
# Self-test for run_capped exit-code propagation.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/ci/lib-run-capped.sh"

RUN_CAPPED_TIMEOUT_SEC=2

if run_capped "false-must-fail" /bin/false; then
  echo "FAIL: expected /bin/false to fail" >&2
  exit 1
fi
echo "OK: /bin/false returned non-zero"

if ! run_capped "true-must-pass" /bin/true; then
  echo "FAIL: expected /bin/true to succeed" >&2
  exit 1
fi
echo "OK: /bin/true returned 0"

if run_capped "sleep-timeout" sleep 10; then
  echo "FAIL: expected sleep 10 to time out" >&2
  exit 1
fi
echo "OK: sleep timed out (non-zero)"

# Simulate test-packs.sh run_part accounting.
PASS=0
FAIL=0
run_part() {
  local name="$1"
  shift
  if run_capped "${name}" "$@"; then
    PASS=$((PASS + 1))
  else
    FAIL=$((FAIL + 1))
  fi
}
run_part "synthetic failure" /bin/false
if [[ "${PASS}" -ne 0 ]] || [[ "${FAIL}" -ne 1 ]]; then
  echo "FAIL: run_part counted failure as PASS (pass=${PASS} fail=${FAIL})" >&2
  exit 1
fi
echo "OK: run_part counts failure"

echo "OK: test-lib-run-capped.sh"