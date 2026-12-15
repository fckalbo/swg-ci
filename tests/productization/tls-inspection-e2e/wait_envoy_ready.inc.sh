#!/usr/bin/env bash
# F-318: bounded Envoy-ready wait (backoff under load; clear timeout; never infinite).
# Sourced by run.sh and by test_wait_envoy_ready.sh.
#
# wait_envoy_ready_file <log_path> [timeout_sec] [ready_regex]
# wait_envoy_ready_docker <container> [timeout_sec] [ready_regex]
#
# Default ready line matches Envoy's "starting main dispatch loop".

wait_envoy_ready_file() {
  local log_path="${1:?log path}"
  local timeout_sec="${2:-90}"
  local ready_re="${3:-starting main dispatch loop}"
  local deadline start now slept sleep_for
  start="$(date +%s)"
  deadline=$((start + timeout_sec))
  sleep_for=0.25
  while true; do
    now="$(date +%s)"
    if [[ -f "$log_path" ]] && grep -qE "$ready_re" "$log_path" 2>/dev/null; then
      return 0
    fi
    if [[ "$now" -ge "$deadline" ]]; then
      echo "FAIL: Envoy did not become ready within ${timeout_sec}s (looking for: ${ready_re})" >&2
      return 1
    fi
    sleep "$sleep_for"
    # Bounded exponential backoff: 0.25 → 0.5 → 1 → 2 → … capped at 2s.
    slept="$(awk -v s="$sleep_for" 'BEGIN { n=s*2; if (n>2) n=2; printf "%.2f", n }')"
    sleep_for="$slept"
  done
}

wait_envoy_ready_docker() {
  local container="${1:?container}"
  local timeout_sec="${2:-90}"
  local ready_re="${3:-starting main dispatch loop}"
  local deadline start now slept sleep_for logs
  start="$(date +%s)"
  deadline=$((start + timeout_sec))
  sleep_for=0.25
  while true; do
    now="$(date +%s)"
    logs="$(docker logs "$container" 2>&1 || true)"
    if printf '%s' "$logs" | grep -qE "$ready_re"; then
      return 0
    fi
    if [[ "$now" -ge "$deadline" ]]; then
      echo "FAIL: Envoy did not become ready within ${timeout_sec}s (looking for: ${ready_re})" >&2
      printf '%s\n' "$logs" | tail -20 >&2
      return 1
    fi
    sleep "$sleep_for"
    slept="$(awk -v s="$sleep_for" 'BEGIN { n=s*2; if (n>2) n=2; printf "%.2f", n }')"
    sleep_for="$slept"
  done
}
