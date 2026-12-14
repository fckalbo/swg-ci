#!/usr/bin/env bash
# Data-plane probe helpers for pilot gates (proxy :80 + Envoy health).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

PILOT_DATAPLANE_STATE="${PILOT_DATAPLANE_STATE:-${ROOT}/benchmark-results/pilot-dataplane-state.env}"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"
PROXY_EXAMPLE_URL="${PROXY_EXAMPLE_URL:-http://example.com/}"
DATAPLANE_FAIL_STREAK_MAX="${PILOT_DATAPLANE_FAIL_STREAK:-3}"

envoy_port80_listening() {
  local name="$1"
  docker exec "$name" awk '$2 ~ /:0050$/ && $4 == "0A" {found=1} END{exit !found}' /proc/net/tcp 2>/dev/null
}

envoy_health_ok() {
  local name="$1"
  [[ "$(docker inspect "$name" --format '{{.State.Health.Status}}' 2>/dev/null || echo unknown)" == "healthy" ]]
}

proxy_http_ok() {
  local code
  code="$(curl -sf -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 \
    -x "${PROXY_URL}" "${PROXY_EXAMPLE_URL}" 2>/dev/null || echo 000)"
  [[ "$code" =~ ^[23] ]]
}

dataplane_probe_ok() {
  proxy_http_ok \
    && envoy_health_ok swg-project-envoy-a-1 \
    && envoy_health_ok swg-project-envoy-b-1 \
    && envoy_port80_listening swg-project-envoy-a-1 \
    && envoy_port80_listening swg-project-envoy-b-1
}

dataplane_probe_report() {
  local proxy_code envoy_a envoy_b p80a p80b
  proxy_code="$(curl -sf -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 \
    -x "${PROXY_URL}" "${PROXY_EXAMPLE_URL}" 2>/dev/null || echo 000)"
  envoy_a="$(docker inspect swg-project-envoy-a-1 --format '{{.State.Health.Status}}' 2>/dev/null || echo unknown)"
  envoy_b="$(docker inspect swg-project-envoy-b-1 --format '{{.State.Health.Status}}' 2>/dev/null || echo unknown)"
  p80a="$(envoy_port80_listening swg-project-envoy-a-1 && echo bound || echo unbound)"
  p80b="$(envoy_port80_listening swg-project-envoy-b-1 && echo bound || echo unbound)"
  echo "proxy=${proxy_code} envoy_a=${envoy_a} envoy_b=${envoy_b} :80_a=${p80a} :80_b=${p80b}"
}

dataplane_fail_streak_bump() {
  local streak=0
  mkdir -p "$(dirname "$PILOT_DATAPLANE_STATE")"
  # shellcheck disable=SC1090
  [[ -f "$PILOT_DATAPLANE_STATE" ]] && source "$PILOT_DATAPLANE_STATE"
  streak="${DATAPLANE_FAIL_STREAK:-0}"
  if dataplane_probe_ok; then
    streak=0
  else
    streak=$((streak + 1))
  fi
  printf 'DATAPLANE_FAIL_STREAK=%s\nLAST_CHECK=%s\n' "$streak" "$(date -Iseconds)" >"$PILOT_DATAPLANE_STATE"
  echo "$streak"
}

dataplane_fail_streak_abort_if_needed() {
  local streak
  streak="$(dataplane_fail_streak_bump)"
  if [[ "$streak" -ge "$DATAPLANE_FAIL_STREAK_MAX" ]]; then
    echo "ABORT: data-plane down ${streak} consecutive checks ($(dataplane_probe_report))" >&2
    exit 1
  fi
}
