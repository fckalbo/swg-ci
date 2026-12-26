#!/usr/bin/env bash
# Module registry integration (doc 24 §B). Sources resolve_modules.py output into the shell.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

amastan_modules_files() {
  local layout="${1:?layout}"
  case "${layout}" in
    ha)
      printf '%s\n' \
        "compose/modules/profiles.yml" \
        "third_party/goblin/deploy/appliance/goblin.compose.yml" \
        "compose/modules/goblin.yml" \
        "compose/modules/sidecar-core-deps.yml" \
        "compose/modules/sidecar-runtime-env.yml"
      ;;
    lite|standard)
      printf '%s\n' \
        "compose/modules/profiles.yml" \
        "third_party/goblin/deploy/appliance/goblin.compose.yml" \
        "compose/modules/goblin.yml" \
        "compose/modules/sidecar-core-deps-standard.yml" \
        "compose/modules/sidecar-runtime-env.yml"
      ;;
    *) echo "ERROR: unknown layout ${layout}" >&2; return 2 ;;
  esac
}

amastan_module_enabled() {
  local mod="${1:?}"
  local layout="${SWG_LAYOUT:-ha}"
  local modules_csv="${SWG_DEPLOY_MODULES:-}"
  local resolve="${ROOT}/scripts/appliance/resolve_modules.py"
  python3 "${resolve}" --layout "${layout}" --modules "${modules_csv}" --format json \
    | python3 -c "import json,sys; d=json.load(sys.stdin); raise SystemExit(0 if d.get('enabled',{}).get('${mod}') else 1)"
}

# Appends compose -f / --profile to HA_COMPOSE. Sets SWG_MODULES_ENABLED. Args: layout modules_csv
amastan_apply_modules_to_compose() {
  local layout="${1:?}"
  local modules_csv="${2:-}"
  local resolve="${ROOT}/scripts/appliance/resolve_modules.py"
  [[ -f "${resolve}" ]] || {
    echo "ERROR: missing ${resolve}" >&2
    return 2
  }
  AMASTAN_MODULE_PROFILES=()
  AMASTAN_MODULES_PRUNE_SERVICES=""
  # W9-6: always reset; the resolver below always prints it (0 or 1), never an inherited value.
  # shellcheck disable=SC2034
  AMASTAN_MODULES_OWN_MONITORING=0
  # shellcheck disable=SC1090
  local pack="${SWG_PACK:-}"
  local resolve_args=(--layout "${layout}" --modules "${modules_csv}")
  [[ -n "${pack}" ]] && resolve_args+=(--pack "${pack}")
  # CI points this at a registry copy (e.g. ai_guard on for Community) to test the resolved set.
  [[ -n "${AMASTAN_MODULES_REGISTRY:-}" ]] && resolve_args+=(--registry "${AMASTAN_MODULES_REGISTRY}")
  # Captured first: `eval "$(...)"` ignores the resolver's exit status, so a refusal (exit 3, the
  # W9-6 Q3 switch/--modules conflict) or an unknown module id would deploy anyway.
  local resolved rc=0
  resolved="$(python3 "${resolve}" "${resolve_args[@]}")" || rc=$?
  if ((rc != 0)); then
    echo "ERROR: module resolver refused (exit ${rc}); nothing deployed" >&2
    return "${rc}"
  fi
  eval "${resolved}"
  if [[ -n "${AMASTAN_MODULES_PACK:-}" ]]; then
    export SWG_PACK="${AMASTAN_MODULES_PACK}"
  fi
  if [[ "${AMASTAN_MODULES_OPERATOR_NAMED:-0}" == "1" ]]; then
    export SWG_MODULES_ENABLED="${AMASTAN_MODULES_ENABLED:-}"
  else
    unset SWG_MODULES_ENABLED
  fi
  export SWG_LAYOUT="${layout}"

  local f
  while IFS= read -r f; do
    HA_COMPOSE="${HA_COMPOSE:-} -f ${f}"
  done < <(amastan_modules_files "${layout}")
  # W9-5 (CTO Q7): the PagerDuty key volume (Alertmanager read-only, sidecar-a writes) on the
  # standard and HA layouts and on the Community pack, which runs on layout lite with
  # SWG_PACK=community; the Lite pack and lab layout lite never get it (design §6.2).
  # W9-6: the sidecar seed of "Use my monitoring" follows the same rule (Lite frozen, W9-6-LITE).
  # W9-4 ruling LITE: the company sign-in objects (Keycloak truststore, keycloak-init's shared host
  # check) follow the same rule: Lite is frozen (docs/design/w9-4-idp-broker.md §8).
  # W7 AS-10: so does the endpoint activity install flag (AMASTAN_ACTIVITY_SENSOR_ALLOWED, default 0).
  if [[ "${layout}" != "lite" || "${SWG_PACK:-}" == "community" ]]; then
    HA_COMPOSE="${HA_COMPOSE} -f compose/modules/alertmanager-pagerduty.yml"
    HA_COMPOSE="${HA_COMPOSE} -f compose/modules/own-monitoring-env.yml"
    HA_COMPOSE="${HA_COMPOSE} -f compose/modules/keycloak-broker.yml"
    HA_COMPOSE="${HA_COMPOSE} -f compose/modules/activity-sensor-env.yml"
  fi

  if ((${#AMASTAN_MODULE_PROFILES[@]} > 0)); then
    local prof
    for prof in "${AMASTAN_MODULE_PROFILES[@]}"; do
      [[ -n "${prof}" ]] || continue
      HA_COMPOSE="${HA_COMPOSE} --profile ${prof}"
    done
  fi
  # W2-L: identity (Keycloak) profile follows SWG_SSO_ENABLED (exactly 1 after trim).
  # shellcheck source=/dev/null
  source "${ROOT}/scripts/appliance/lib-sso-enabled.sh"
  # The environment when it sets the switch, else the stack .env (its last line: the shared reader).
  amastan_sso_enabled_resolve "${ROOT}/.env"
  local sso="$AMASTAN_SSO_RAW"
  if amastan_sso_enabled_is_on "$sso"; then
    case " $HA_COMPOSE " in
      *" --profile sso "*) ;;
      *) HA_COMPOSE="${HA_COMPOSE} --profile sso" ;;
    esac
  fi
  if [[ "${AMASTAN_MODULES_OPERATOR_NAMED:-0}" == "1" ]]; then
    echo "==> modules layout=${layout} enabled=${SWG_MODULES_ENABLED:-}" >&2
    amastan_warn_ff_modules_excluded "${layout}" "${modules_csv}"
  else
    echo "==> modules layout=${layout} enabled=layout defaults" >&2
  fi
}

# Warn when explicit --modules turns off a module whose S8 FF_* flag is still on in .env.
amastan_warn_ff_modules_excluded() {
  local layout="${1:?}"
  local modules_csv="${2:-}"
  local envf="${ROOT}/.env"
  [[ -f "${envf}" ]] || return 0
  local resolve="${ROOT}/scripts/appliance/resolve_modules.py"
  python3 - "${layout}" "${modules_csv}" "${envf}" "${ROOT}/config/modules/registry.yaml" "${resolve}" <<'PY' || true
import json, subprocess, sys
from pathlib import Path

layout, modules_csv, env_path, registry_path, resolve_py = sys.argv[1:6]
proc = subprocess.run(
    [sys.executable, resolve_py, "--layout", layout, "--modules", modules_csv, "--format", "json"],
    capture_output=True,
    text=True,
    check=True,
)
enabled = json.loads(proc.stdout).get("enabled") or {}

def read_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out

env = read_env(Path(env_path))
try:
    import yaml  # type: ignore
except ImportError:
    sys.exit(0)
registry = (yaml.safe_load(Path(registry_path).read_text(encoding="utf-8")) or {}).get("modules") or {}

def truthy(v: str) -> bool:
    return v.strip().lower() in ("1", "true", "yes", "on")

for mod_id, spec in sorted(registry.items()):
    if mod_id == "core" or enabled.get(mod_id):
        continue
    spec = spec or {}
    flags_on = spec.get("flags_on") or {}
    for flag, _ in flags_on.items():
        if truthy(env.get(flag, "")):
            print(
                f"WARN: --modules excludes {mod_id!r} but {flag}=true in .env (S8 loop may still run it)",
                file=sys.stderr,
            )
PY
}

# Stops the containers of switched-off modules (compose `up -d` leaves them running). The resolver
# decides the list: modules an operator --modules list left out, and the W9-6 "Use my monitoring"
# set (SWG_OWN_MONITORING=1) where this layout runs it. Empty list: nothing is called.
# Ruling W9-6 P3-FOLD: never silent. A resolver or compose failure prints compose's own error and
# "not applied", and returns non-zero for the caller to keep (Health also shows a set service that
# still answers as "not applied", never "off by your choice"). Each step checks its own exit: callers
# keep the exit with `|| rc=$?`, where errexit is off.
amastan_stop_module_services_off() {
  local layout="${1:?}"
  local modules_csv="${2:-}"
  local resolve="${ROOT}/scripts/appliance/resolve_modules.py"
  local json prune rc=0
  json="$(python3 "${resolve}" --layout "${layout}" --modules "${modules_csv}" --format json)" || rc=$?
  if ((rc == 0)); then
    prune="$(printf '%s' "${json}" | python3 -c 'import json,sys; print(" ".join(json.load(sys.stdin).get("prune_services") or []))')" || rc=$?
  fi
  if ((rc != 0)); then
    echo "ERROR: module resolver failed (exit ${rc}) choosing what to stop; switched-off modules and Use my monitoring are not applied" >&2
    return "${rc}"
  fi
  [[ -n "${prune}" ]] || return 0
  # shellcheck disable=SC2086
  ${HA_COMPOSE:-} rm -s -f ${prune} >/dev/null || rc=$?
  if ((rc != 0)); then
    echo "ERROR: could not stop ${prune} (docker compose rm exit ${rc}); switched-off modules and Use my monitoring are not applied" >&2
    return "${rc}"
  fi
}
