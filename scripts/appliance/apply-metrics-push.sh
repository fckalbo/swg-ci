#!/usr/bin/env bash
# W9-2 §4.6 (HA lab): start, reload or stop the metrics-push service for the Python host agent.
# Uses the compose argv saved in runtime.env (the apply-admin-ui-scheme.sh pattern) and keeps
# SWG_METRICS_PUSH_ENABLED in the stack .env so deploy-lab-appliance-ha.sh keeps the profile on or off.
# Not a full lab deploy. The host agent writes the files under /var/lib/amastan/metrics-push first.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"

SERVICE="metrics-push"

usage() {
  echo "Usage: apply-metrics-push.sh up|HUP|stop ${SERVICE}" >&2
}

[[ $# -eq 2 && "$2" == "${SERVICE}" ]] || { usage; exit 2; }
VERB="$1"
case "${VERB}" in
  up|HUP|stop) ;;
  *) usage; exit 2 ;;
esac

if ! amastan_compose_from_runtime; then
  echo "ERROR: runtime.env missing; refuse to guess the compose argv" >&2
  exit 1
fi

# Persist the switch (only this key; .env is not sourced).
set_flag() {
  local env_file="${REMOTE_DIR:-${ROOT}}/.env" tmp
  [[ -f "${env_file}" ]] || return 0
  tmp="$(mktemp "${env_file}.XXXXXX")"
  grep -v '^SWG_METRICS_PUSH_ENABLED=' "${env_file}" >"${tmp}" || true
  printf 'SWG_METRICS_PUSH_ENABLED=%s\n' "$1" >>"${tmp}"
  chmod --reference="${env_file}" "${tmp}" 2>/dev/null || chmod 600 "${tmp}"
  mv -f "${tmp}" "${env_file}"
}

case "${VERB}" in
  up)
    set_flag 1
    "${AMASTAN_COMPOSE[@]}" --profile "${SERVICE}" up -d --no-deps "${SERVICE}"
    ;;
  HUP)
    ids="$("${AMASTAN_COMPOSE[@]}" --profile "${SERVICE}" ps -q "${SERVICE}")"
    [[ -n "${ids}" ]] || { echo "ERROR: ${SERVICE} is not running" >&2; exit 1; }
    # shellcheck disable=SC2086
    docker kill -s HUP ${ids} >/dev/null
    ;;
  stop)
    set_flag 0
    "${AMASTAN_COMPOSE[@]}" --profile "${SERVICE}" stop "${SERVICE}"
    "${AMASTAN_COMPOSE[@]}" --profile "${SERVICE}" rm -f "${SERVICE}" >/dev/null
    ;;
esac
echo "OK: ${SERVICE} ${VERB}"
