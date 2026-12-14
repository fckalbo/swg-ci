#!/usr/bin/env bash
# Memory- and time-limited subprocess (test-packs / compose locks).
set -euo pipefail

# 2 GiB virtual memory cap; 300s wall clock.
RUN_CAPPED_MEMORY_KB="${RUN_CAPPED_MEMORY_KB:-2097152}"
RUN_CAPPED_TIMEOUT_SEC="${RUN_CAPPED_TIMEOUT_SEC:-300}"

run_capped() {
  local reason_on_fail="${1:?reason}"
  shift
  local rc=0
  set +e
  if command -v systemd-run >/dev/null 2>&1 \
    && systemd-run --user --scope -- /bin/true >/dev/null 2>&1; then
    timeout "${RUN_CAPPED_TIMEOUT_SEC}" systemd-run --user --scope \
      -p "MemoryMax=2G" -p "MemorySwapMax=0" -- "$@"
    rc=$?
  else
    timeout "${RUN_CAPPED_TIMEOUT_SEC}" bash -c '
      ulimit -v "'"${RUN_CAPPED_MEMORY_KB}"'" 2>/dev/null || true
      exec "$@"
    ' _ "$@"
    rc=$?
  fi
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    return 0
  fi
  if [[ "${rc}" -eq 124 ]]; then
    echo "FAIL: ${reason_on_fail} (timeout ${RUN_CAPPED_TIMEOUT_SEC}s)" >&2
  elif [[ "${rc}" -eq 137 ]] || [[ "${rc}" -eq 143 ]]; then
    echo "FAIL: ${reason_on_fail} (killed: likely memory limit)" >&2
  else
    echo "FAIL: ${reason_on_fail} (exit ${rc})" >&2
  fi
  return "${rc}"
}