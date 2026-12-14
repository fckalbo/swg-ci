#!/usr/bin/env bash
# Helpers for build-qcow2: packer logging, serial fail-fast watcher.
set -euo pipefail

_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERIAL_FAIL_PATTERNS_FILE="${SERIAL_FAIL_PATTERNS_FILE:-$_LIB_DIR/serial-fail-patterns.txt}"

amastan_serial_log_shows_failure() {
  local serial_log=${1:?}
  [[ -f $serial_log ]] || return 1
  [[ -f $SERIAL_FAIL_PATTERNS_FILE ]] || return 1
  grep -qE -f "$SERIAL_FAIL_PATTERNS_FILE" "$serial_log"
}

amastan_serial_watch_start() {
  local serial_log=${1:?}
  local packer_pid=${2:?}
  (
    while kill -0 "$packer_pid" 2>/dev/null; do
      if amastan_serial_log_shows_failure "$serial_log"; then
        printf 'build-qcow2: subiquity failure detected in %s — stopping packer (pid %s)\n' \
          "$serial_log" "$packer_pid" >&2
        kill -TERM "$packer_pid" 2>/dev/null || true
        sleep 2
        kill -KILL "$packer_pid" 2>/dev/null || true
        exit 0
      fi
      sleep 2
    done
  ) &
  SERIAL_WATCH_PID=$!
}

amastan_serial_watch_stop() {
  [[ -n ${SERIAL_WATCH_PID:-} ]] || return 0
  kill "$SERIAL_WATCH_PID" 2>/dev/null || true
  wait "$SERIAL_WATCH_PID" 2>/dev/null || true
  unset SERIAL_WATCH_PID
}