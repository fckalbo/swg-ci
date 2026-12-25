#!/usr/bin/env bash
# Persist ADMIN_UI_SCHEME / HTTP hatch and recreate Admin UI via compose argv
# already stored in runtime.env. Not a silent nginx rewrite. Not a full lab deploy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"

SCHEME=""
HATCH_UNTIL=""
CLEAR_HATCH=0
# W9-SEC1 R3: compose is skipped only with --skip-compose (no AMASTAN_ADMIN_UI_SKIP_COMPOSE: the root
# host agent no longer passes it, nothing else sets it).
SKIP_COMPOSE=0

usage() {
  cat <<'EOF'
Usage: apply-admin-ui-scheme.sh --scheme http|https [--hatch-until ISO] [--clear-hatch] [--skip-compose]

Writes runtime.env then recreates admin-ui (and HTTPS overlay services when scheme=https).
Does not run deploy-lab-appliance-ha.sh.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --scheme) SCHEME="${2:?}"; shift 2 ;;
    --hatch-until) HATCH_UNTIL="${2:?}"; shift 2 ;;
    --clear-hatch) CLEAR_HATCH=1; shift ;;
    --skip-compose) SKIP_COMPOSE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown arg: $1" >&2; usage; exit 2 ;;
  esac
done

case "${SCHEME}" in
  http|https) ;;
  *) echo "ERROR: --scheme must be http or https" >&2; exit 2 ;;
esac

if [[ "${CLEAR_HATCH}" -eq 1 && -n "${HATCH_UNTIL}" ]]; then
  echo "ERROR: --clear-hatch and --hatch-until are mutually exclusive" >&2
  exit 2
fi

if ! amastan_load_runtime_env; then
  echo "ERROR: runtime.env missing; refuse to invent Admin UI scheme without a saved appliance env" >&2
  exit 1
fi

export ADMIN_UI_SCHEME="${SCHEME}"
if [[ "${CLEAR_HATCH}" -eq 1 ]]; then
  ADMIN_UI_HTTP_HATCH_UNTIL=""
else
  ADMIN_UI_HTTP_HATCH_UNTIL="${HATCH_UNTIL}"
fi
export ADMIN_UI_HTTP_HATCH_UNTIL

ADMIN_UI_HTTP_HATCH=0
if [[ -n "${ADMIN_UI_HTTP_HATCH_UNTIL}" ]]; then
  now_epoch="$(date -u +%s)"
  hatch_epoch="$(date -u -d "${ADMIN_UI_HTTP_HATCH_UNTIL}" +%s 2>/dev/null || true)"
  if [[ -n "${hatch_epoch}" && "${hatch_epoch}" -gt "${now_epoch}" ]]; then
    ADMIN_UI_HTTP_HATCH=1
  fi
fi
export ADMIN_UI_HTTP_HATCH

compose_cmd="${SWG_COMPOSE_CMD:-}"
if [[ -z "${compose_cmd}" ]]; then
  echo "ERROR: SWG_COMPOSE_CMD missing in runtime.env" >&2
  exit 1
fi
compose_cmd="$(amastan_compose_for_admin_ui_scheme "${compose_cmd}" "${ADMIN_UI_SCHEME}")"
amastan_write_runtime_env "${SWG_LAYOUT:-ha}" "${compose_cmd}"

if [[ "${SKIP_COMPOSE}" == "1" ]]; then
  echo "OK: runtime.env updated scheme=${ADMIN_UI_SCHEME} hatch=${ADMIN_UI_HTTP_HATCH} (compose skipped)"
  exit 0
fi

# shellcheck disable=SC2086
COMPOSE_ARR=( ${compose_cmd} )
if [[ "${ADMIN_UI_SCHEME}" == "https" ]]; then
  "${COMPOSE_ARR[@]}" up -d --force-recreate admin-ui sidecar-a grafana_ha keycloak
else
  "${COMPOSE_ARR[@]}" up -d --force-recreate admin-ui
fi
echo "OK: applied Admin UI scheme=${ADMIN_UI_SCHEME} hatch=${ADMIN_UI_HTTP_HATCH}"
