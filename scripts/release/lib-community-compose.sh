#!/usr/bin/env bash
# Community image compose argv — lite + pack modules; product overlays only (compose/community/*).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SKU_FILE="${AMASTAN_COMMUNITY_SKU_FILE:-$REPO_ROOT/config/sku/community.env}"

die() { printf 'lib-community-compose: %s\n' "$*" >&2; exit 1; }

[[ -f "$SKU_FILE" ]] || die "missing Community SKU file: $SKU_FILE"

# shellcheck disable=SC1090
set -a
# shellcheck source=/dev/null
source "$SKU_FILE"
set +a

[[ "${SWG_LAYOUT:-}" == "lite" ]] || die "Community SKU requires SWG_LAYOUT=lite (got ${SWG_LAYOUT:-empty})"
case "${SWG_SKU:-}" in
  community|community-lite|community-standard|sku-25) ;;
  *)
    die "not a Community SKU: SWG_SKU=${SWG_SKU:-empty} (expected community or community-lite)"
    ;;
esac

# shellcheck disable=SC1091
source "$REPO_ROOT/scripts/appliance/lib-modules.sh"
# shellcheck disable=SC1091
source "$REPO_ROOT/scripts/appliance/lib-runtime-env.sh"

community_compose_base_for_layout() {
  local pack="${1:?}"
  printf '%s' "docker compose -p amastan-community -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.ha-data.yml -f compose/community/appliance-services.yml -f compose/community/appliance-ha-deps.yml -f compose/community/appliance-mail.yml -f compose/community/appliance-scan.yml -f compose/layout/standard.yml -f compose/layout/lite.yml -f compose/packs/${pack}-pack.yml --profile appliance --profile ha-redundant"
}

amastan_community_compose_argv() {
  local layout="lite"
  local pack="${AMASTAN_COMMUNITY_PACK:-community}"
  case "${pack}" in
    lite|community) ;;
    *) die "invalid AMASTAN_COMMUNITY_PACK=${pack} (want lite|community)" ;;
  esac
  export SWG_LAYOUT="${layout}"
  export SWG_PACK="${pack}"
  # Not `local ADMIN_UI_SCHEME`: that hides the exported value Setup apply passes
  # (amastan_read_public_env_key reads ${!key} first), so a stale http in .env won
  # and the HTTPS overlay (Admin UI cert mount) was left out on rc10.
  local ui_scheme
  ui_scheme="$(amastan_admin_ui_scheme)"
  HA_COMPOSE="$(community_compose_base_for_layout "${pack}")"
  # Explicit return: callers run this in `$(...)` or an `&&` list, where errexit is off (W9-6 Q3).
  amastan_apply_modules_to_compose "${layout}" "${AMASTAN_COMMUNITY_MODULES:-}" || return $?
  # After compose/modules/profiles.yml — Community-specific profile clamps (e.g. drop MinIO).
  HA_COMPOSE="${HA_COMPOSE} -f compose/community/appliance-product-profiles.yml"
  # ai-guard overlay only on the Community pack and only when the RESOLVED module set holds
  # mod-ai-guard (registry defaults plus any operator list; services stay []). It is not keyed
  # on SWG_MODULES_ENABLED, which is set only when the operator names modules. Lite never gets
  # it: the Lite image does not ship amastan/ai-guard (resolve_modules.py also forces the module
  # and its profile off for Lite).
  if [[ "${pack}" == "community" ]]; then
    local prof
    for prof in "${AMASTAN_MODULE_PROFILES[@]:-}"; do
      if [[ "${prof}" == "mod-ai-guard" ]]; then
        HA_COMPOSE="${HA_COMPOSE} -f compose/community/appliance-ai-guard.yml"
        break
      fi
    done
  fi
  HA_COMPOSE="$(amastan_compose_for_admin_ui_scheme "${HA_COMPOSE}" "${ui_scheme}")"
  # W2-L: append --profile sso only when SWG_SSO_ENABLED is exactly 1 after trim.
  # shellcheck source=/dev/null
  source "$REPO_ROOT/scripts/appliance/lib-sso-enabled.sh"
  # The environment when it sets the switch, else the stack .env (its last line: the shared reader).
  # W9-SEC1: the .env of this helper's own tree (/opt/amastan on a box), never a root the environment
  # names; amastan-agent runs the helper from the install root (stackenv/compose.go).
  amastan_sso_enabled_resolve "$REPO_ROOT/.env"
  local sso="$AMASTAN_SSO_RAW"
  if amastan_sso_enabled_is_on "$sso"; then
    case " $HA_COMPOSE " in
      *" --profile sso "*) ;;
      *) HA_COMPOSE="${HA_COMPOSE} --profile sso" ;;
    esac
  fi
  # W9-2 §4.6: --profile metrics-push when SWG_METRICS_PUSH_ENABLED is 1 (the environment, else the
  # last line of the stack .env; amastan-agent keeps it through amastan-priv metrics-push).
  local push="${SWG_METRICS_PUSH_ENABLED-}" push_env="$REPO_ROOT/.env"
  if [[ -z "${push}" && -f "${push_env}" ]]; then
    push="$(sed -n 's/^[[:space:]]*SWG_METRICS_PUSH_ENABLED[[:space:]]*=[[:space:]]*//p' "${push_env}" | tail -1 | tr -d '"'"'"' \r')"
  fi
  if [[ "${push}" == "1" ]]; then
    case " $HA_COMPOSE " in
      *" --profile metrics-push "*) ;;
      *) HA_COMPOSE="${HA_COMPOSE} --profile metrics-push" ;;
    esac
  fi
  # W4-HW-a round 8: Lite's SWG_ML_DISABLED=1 must be the last -f writer after
  # compose/modules/sidecar-runtime-env.yml (shared ${SWG_ML_DISABLED:-} passthrough).
  # Use a pin-only overlay — never re-append lite-pack.yml (Compose 2.40.3 rejects
  # duplicate list fields when the same file appears twice).
  if [[ "${pack}" == "lite" ]]; then
    HA_COMPOSE="${HA_COMPOSE} -f compose/packs/lite-ml-pin.yml"
  fi
  printf '%s' "$HA_COMPOSE"
}

amastan_community_layout_line() {
  printf 'layout: lite pack=%s SWG_SKU=%s\n' "${SWG_PACK:-community}" "${SWG_SKU:-unknown}"
}
# The resolved module list (core included), comma separated, for AMASTAN_COMMUNITY_PACK and
# AMASTAN_COMMUNITY_MODULES (empty = the pack's defaults). Same resolver as the compose argv.
amastan_community_modules_enabled() {
  local pack="${AMASTAN_COMMUNITY_PACK:-community}"
  case "${pack}" in
    lite|community) ;;
    *) die "invalid AMASTAN_COMMUNITY_PACK=${pack} (want lite|community)" ;;
  esac
  local reg=()
  [[ -n "${AMASTAN_MODULES_REGISTRY:-}" ]] && reg=(--registry "${AMASTAN_MODULES_REGISTRY}")
  python3 "${REPO_ROOT}/scripts/appliance/resolve_modules.py" --layout lite --pack "${pack}" \
    --modules "${AMASTAN_COMMUNITY_MODULES:-}" "${reg[@]}" --format json |
    python3 -I -c 'import json,sys; ids=json.load(sys.stdin).get("env_enabled_ids") or []; print(",".join(["core"]+[i for i in ids if i!="core"]))'
}
