#!/usr/bin/env bash
# W4-CI / F-318: Envoy-ready wait helper — ready within N succeeds; missing ready → timeout error.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INC="${HERE}/wait_envoy_ready.inc.sh"

[[ -f "$INC" ]] || { echo "FAIL: missing $INC (extract Envoy wait helper for F-318)" >&2; exit 1; }
# shellcheck disable=SC1090
source "$INC"

work="$(mktemp -d "${TMPDIR:-/tmp}/tlse2e-wait.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# Ready within N (file already contains the ready line).
printf 'preamble\nstarting main dispatch loop\nmore\n' >"$work/ready.log"
if ! wait_envoy_ready_file "$work/ready.log" 3; then
  echo "FAIL: expected ready log to succeed within timeout" >&2
  exit 1
fi
echo "OK: ready log succeeds"

# Missing ready → timeout with a clear message (no infinite wait).
: >"$work/empty.log"
set +e
err="$(wait_envoy_ready_file "$work/empty.log" 2 2>&1)"
rc=$?
set -e
if [[ "$rc" -eq 0 ]]; then
  echo "FAIL: expected timeout when ready line never appears" >&2
  exit 1
fi
if ! printf '%s' "$err" | grep -qiE 'timeout|did not become ready|Envoy'; then
  echo "FAIL: timeout error must name Envoy/timeout; got: $err" >&2
  exit 1
fi
echo "OK: missing ready → timeout error"

# Bounded backoff: helper must not sleep a fixed 1s × N only (must expose backoff or deadline).
if ! type wait_envoy_ready_file | grep -qE 'sleep|backoff|deadline|monotonic|SECONDS'; then
  # type may not show function body on all bash; inspect the include instead.
  if ! grep -qE 'backoff|deadline|sleep ' "$INC"; then
    echo "FAIL: wait helper must use a bounded wait (backoff/deadline), not an open loop" >&2
    exit 1
  fi
fi
echo "OK: wait helper is bounded"

echo "OK: test_wait_envoy_ready.sh"
