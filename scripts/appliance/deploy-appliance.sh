#!/usr/bin/env bash
# Layout-aware appliance deploy (doc 24 §A3 + §B).
#   ./scripts/appliance/deploy-appliance.sh --layout {lite|standard|ha} [--modules a,b,c]
#   ./scripts/appliance/deploy-appliance.sh --layout standard --print-compose
# Writes runtime.env (quoted, mode 600) so recover/reboot reuse compose argv + MAIL/ALERT.
# Lab HA path: deploy-lab-appliance-ha.sh remains the HA implementation (--layout ha).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-modules.sh"

LAYOUT="ha"
PACK=""
MODULES=""
REMOTE_DIR="${REMOTE_DIR:-${ROOT}}"
PRINT_COMPOSE=0

usage() {
  cat <<'EOF'
Usage: deploy-appliance.sh --layout {lite|standard|ha} [--pack lite|community] [--modules csv] [--print-compose]

  ha             Today's lab file set (default). Delegates to deploy-lab-appliance-ha.sh.
  standard       Base appliance + compose/layout/standard.yml (single envoy/sidecar).
  lite           standard + compose/layout/lite.yml (tighter limits; module defaults per registry).
  --pack         Free pack when layout=lite (default lite). community = all features except ai-heavy.
  --modules      Override enabled modules (comma-separated ids). Omit for layout defaults.
  --print-compose  Print the full docker compose argv for --layout and exit 0 (CI).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --layout) LAYOUT="${2:?}"; shift 2 ;;
    --pack) PACK="${2:?}"; shift 2 ;;
    --modules) MODULES="${2:-}"; shift 2 ;;
    --print-compose) PRINT_COMPOSE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown arg: $1" >&2; usage; exit 2 ;;
  esac
done

case "${LAYOUT}" in
  ha|standard|lite) ;;
  *) echo "ERROR: --layout must be lite|standard|ha" >&2; exit 2 ;;
esac

case "${PACK}" in
  ""|lite|community) ;;
  *) echo "ERROR: --pack must be lite|community" >&2; exit 2 ;;
esac

if [[ -n "${PACK}" && "${LAYOUT}" != "lite" ]]; then
  echo "ERROR: --pack applies only with --layout lite" >&2
  exit 2
fi

if [[ "${LAYOUT}" == "lite" && -z "${PACK}" ]]; then
  PACK="${SWG_PACK:-lite}"
fi
export SWG_PACK="${PACK}"

ADMIN_UI_SCHEME="$(amastan_admin_ui_scheme)"
export ADMIN_UI_SCHEME

cd "${REMOTE_DIR}"

compose_base_for_layout() {
  case "$1" in
    ha)
      printf '%s' 'docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f docker-compose.lab-appliance.yml --profile appliance --profile ha --profile ha-redundant --profile email'
      ;;
    standard)
      printf '%s' 'docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f docker-compose.lab-appliance.yml -f compose/layout/standard.yml --profile appliance --profile ha-redundant'
      ;;
    lite)
      printf '%s' "docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f docker-compose.lab-appliance.yml -f compose/layout/standard.yml -f compose/layout/lite.yml -f compose/packs/${PACK:-lite}-pack.yml --profile appliance --profile ha-redundant"
      ;;
  esac
}

compose_for_layout() {
  local layout="${1:?}"
  export SWG_PACK="${PACK:-lite}"
  HA_COMPOSE="$(compose_base_for_layout "${layout}")"
  # Explicit return: this runs in `$(compose_for_layout ...)`, where errexit is off (W9-6 Q3).
  amastan_apply_modules_to_compose "${layout}" "${MODULES}" || return $?
  HA_COMPOSE="$(amastan_compose_for_admin_ui_scheme "${HA_COMPOSE}" "${ADMIN_UI_SCHEME}")"
  # W4-HW-a round 8: Lite pin must win by -f order after modules passthrough
  # (same last-writer rule as lib-community-compose.sh). Pin-only overlay —
  # never re-append lite-pack.yml (Compose 2.40.3 duplicate-list rejection).
  if [[ "${layout}" == "lite" && "${SWG_PACK}" == "lite" ]]; then
    HA_COMPOSE="${HA_COMPOSE} -f compose/packs/lite-ml-pin.yml"
  fi
  printf '%s' "${HA_COMPOSE}"
}

# Canonical HA argv (base stack only) — must stay byte-identical to HA_COMPOSE in deploy-lab-appliance-ha.sh
# before modules / HTTPS overlay append in deploy.
HA_COMPOSE_CANONICAL='docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f docker-compose.lab-appliance.yml --profile appliance --profile ha --profile ha-redundant --profile email'

assert_ha_compose_parity() {
  local wrapper lab_line
  wrapper="$(compose_base_for_layout ha)"
  lab_line="$(sed -n "s/^HA_COMPOSE='\\(.*\\)'$/\\1/p" "${ROOT}/scripts/appliance/deploy-lab-appliance-ha.sh" | head -1)"
  echo "==> HA_COMPOSE parity check (base stack)"
  echo "    wrapper: ${wrapper}"
  echo "    lab:     ${lab_line}"
  if [[ "${wrapper}" != "${lab_line}" ]]; then
    echo "ERROR: deploy-appliance ha compose differs from deploy-lab HA_COMPOSE — refuse lab deploy" >&2
    diff -u <(printf '%s\n' "${lab_line}") <(printf '%s\n' "${wrapper}") >&2 || true
    exit 2
  fi
  if [[ "${wrapper}" != "${HA_COMPOSE_CANONICAL}" ]]; then
    echo "ERROR: wrapper ha compose drifted from HA_COMPOSE_CANONICAL" >&2
    exit 2
  fi
  echo "OK: HA_COMPOSE identical (diff empty)"
}

if [[ "${PRINT_COMPOSE}" -eq 1 ]]; then
  compose_for_layout "${LAYOUT}"
  printf '\n'
  exit 0
fi

if [[ "${LAYOUT}" == "ha" ]]; then
  assert_ha_compose_parity
  echo "==> layout=ha — delegating to deploy-lab-appliance-ha.sh (writes runtime.env at end)"
  export SWG_LAYOUT=ha
  export SWG_WRITE_RUNTIME_ENV=1
  export SWG_DEPLOY_MODULES="${MODULES}"
  export SWG_COMPOSE_CMD_OVERRIDE
  SWG_COMPOSE_CMD_OVERRIDE="$(compose_base_for_layout ha)"
  exec bash "${ROOT}/scripts/appliance/deploy-lab-appliance-ha.sh"
fi

echo "==> layout=${LAYOUT} pack=${SWG_PACK:-} modules=${MODULES:-layout-defaults}"
echo "WARN: writing runtime.env + validating compose config for layout=${LAYOUT}."
echo "      Lab HA stays --layout ha. Lite AI uses ai-lite (keep3); set AI_LITE_WEIGHTS_HOST before up -d."

echo "==> DLP engine internal token (.env mode 600; value never printed)"
chmod +x "${ROOT}/scripts/ops/ensure-dlp-engine-token.sh"
"${ROOT}/scripts/ops/ensure-dlp-engine-token.sh"
echo "==> cert-rotator API token (.env mode 600; value never printed)"
chmod +x "${ROOT}/scripts/ops/ensure-cert-rotator-token.sh"
"${ROOT}/scripts/ops/ensure-cert-rotator-token.sh"

# W2-K2: secrets/<service>.env are written before the first compose call below. Every compose
# file names them as required env_file entries, so `compose config` fails without them ("env
# file ... not found" on a fresh checkout). Only the files are written, from the .env the token
# steps above completed: no ownership change, no listen address change. In a subshell, so that
# the stack-prepare library's names stay out of this script.
echo "==> secrets/*.env (per-service env files, before any compose call)"
(
  STACK_PREPARE_LIB="${ROOT}/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
  ROOT="${REMOTE_DIR}"
  DOCKER="${DOCKER:-docker}"
  log() { echo "$*"; }
  die() { echo "ERROR: $*" >&2; exit 1; }
  # shellcheck disable=SC1090
  source "${STACK_PREPARE_LIB}"
  # W2-L: a box that pre-dates SWG_SSO_ENABLED always ran Keycloak. The same upgrade default
  # as stack start (=1, added once, never over an existing line), so that the sidecars and
  # the Keycloak this deploy keeps running agree.
  prep_ensure_upgrade_defaults
  # W3-K r5: the content workers' Mongo account passwords (as stack start), then the check
  # that fails naming a missing key; without them the workers get no Mongo sign-in.
  prep_ensure_mongo_worker_passwords
  prep_require_mongo_worker_passwords
  prep_write_service_secrets
)

case "${LAYOUT}" in
  lite)
    amastan_ensure_lab_product_image_tag
    amastan_require_local_amastan_product_images
    ;;
  standard)
    amastan_ensure_lab_product_image_tag
    ;;
esac

COMPOSE_CMD="$(compose_for_layout "${LAYOUT}")"
export SWG_LAYOUT="${LAYOUT}"

# W9-1e: the management egress (docs/design/w9-1-siem-tls.md §14.15-§14.18), one order: the
# argv from compose_for_layout, the prep (lab marker: off; else the host firewall must verify:
# on), the egress step (every overlay form stripped, the overlay appended last only when on),
# then the gate on the rendered model, before the first use of COMPOSE_CMD. In a subshell like
# the secrets step above; it prints the final argv, and any refusal stops the deploy here.
echo "==> management egress (host firewall, overlay, rendered-model gate)"
COMPOSE_CMD="$(
  set -euo pipefail
  STACK_PREPARE_LIB="${ROOT}/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
  ROOT="${REMOTE_DIR}"
  DOCKER="${DOCKER:-docker}"
  log() { echo "$*" >&2; }
  die() { echo "ERROR: $*" >&2; exit 1; }
  # shellcheck disable=SC1090
  source "${STACK_PREPARE_LIB}"
  prep_require_host_firewall
  _final="$(amastan_mgmt_egress_argv "${COMPOSE_CMD}")"
  read -r -a _argv <<<"${_final}"
  amastan_mgmt_egress_gate "${_argv[@]}"
  prep_mgmt_egress_subnet
  printf '%s' "${_final}"
)"

# W2-N: rebuild derived Envoy when the image label does not match inputs (standard/lite layouts).
# shellcheck source=scripts/appliance/lib-envoy-image-build.sh
source "${ROOT}/scripts/appliance/lib-envoy-image-build.sh"
amastan_ensure_envoy_images "${REMOTE_DIR}" swg-project envoy-a

# shellcheck disable=SC2086
${COMPOSE_CMD} config --quiet
if [[ -x "${ROOT}/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" ]]; then
  # Sidecar owns the policy snapshot; rotate the classify JWT and render private Envoy configs.
  # shellcheck disable=SC2086
  ${COMPOSE_CMD} up -d sidecar-a
  "${ROOT}/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" --prepare-only
fi
# shellcheck disable=SC2086
${COMPOSE_CMD} config --quiet
echo "OK: compose config valid for layout=${LAYOUT}"

amastan_write_runtime_env "${LAYOUT}" "${COMPOSE_CMD}"
echo "layout=${LAYOUT}: runtime.env recorded. Full up -d for non-ha layouts lands with A4 measure VM."
