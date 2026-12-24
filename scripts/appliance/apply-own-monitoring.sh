#!/usr/bin/env bash
# W9-6 §5.2 (HA lab): "Use my monitoring" on|off for the Python host agent (own_monitoring_ops.py).
# The module resolver decides what stops or starts, from the saved runtime.env (SWG_LAYOUT,
# SWG_MODULES_ENABLED) and the switch, never from the caller. Prometheus and Alertmanager are never
# touched (founder D9). Uses the compose argv saved in runtime.env (the apply-metrics-push.sh pattern).
# Keeps SWG_OWN_MONITORING in the stack .env, written after the services changed, so a failure leaves
# the saved switch as it was. Not a full lab deploy.
#
# Exit: 0 done (stdout: one JSON line {"state","stopped","started"}; compose output goes to stderr);
#       1 failed; 2 usage; 3 refused: the operator's module list names obs_full while the switch would
#       be on (ruling W9-6 Q3: refuse, never override; the resolver's message names both settings).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"

KEY="SWG_OWN_MONITORING"

# Ruling W9-6 P3-FOLD: every Python child runs as the Go priv path runs the resolver
# (/usr/bin/python3 -I, priv.CleanExecEnv): a fixed environment, so nothing the caller exported
# (PYTHONPATH, PYTHONSTARTUP, AMASTAN_MODULES_FILE, a python3 earlier on PATH) changes a decision.
# The resolver reads neither HOME nor USER, so only PATH and LANG are set.
clean_env() {
  /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 "$@"
}

usage() {
  echo "Usage: apply-own-monitoring.sh on|off" >&2
}

[[ $# -eq 1 ]] || { usage; exit 2; }
case "$1" in
  on) WANT=1 ;;
  off) WANT=0 ;;
  *) usage; exit 2 ;;
esac

if ! amastan_compose_from_runtime; then
  echo "ERROR: runtime.env missing; refuse to guess the compose argv" >&2
  exit 1
fi
ENV_FILE="${REMOTE_DIR:-${ROOT}}/.env"
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "ERROR: stack .env missing (${ENV_FILE}); the switch would not survive the next deploy" >&2
  exit 1
fi
LAYOUT="${SWG_LAYOUT:-}"
case "${LAYOUT}" in
  ha|standard|lite) ;;
  *) echo "ERROR: runtime.env has no SWG_LAYOUT (ha|standard|lite)" >&2; exit 1 ;;
esac
MODULES="${SWG_MODULES_ENABLED:-}"
if [[ ! "${MODULES}" =~ ^[a-z0-9_,-]*$ ]]; then
  echo "ERROR: runtime.env SWG_MODULES_ENABLED is not a module list" >&2
  exit 1
fi

rc=0
PLAN="$(clean_env SWG_OWN_MONITORING="${WANT}" /usr/bin/python3 -I "${ROOT}/scripts/appliance/resolve_modules.py" \
  --layout "${LAYOUT}" --modules "${MODULES}" --stack-env "${ENV_FILE}" --format json)" || rc=$?
if ((rc == 3)); then
  exit 3
elif ((rc != 0)); then
  echo "ERROR: module resolver failed (exit ${rc}); nothing changed" >&2
  exit 1
fi

# Line 1: the module's compose profile. Line 2: the services to stop (on) or start (off).
rc=0
DECIDED="$(printf '%s' "${PLAN}" | clean_env /usr/bin/python3 -I -c '
import json, re, sys
want = sys.argv[1] == "1"
d = json.load(sys.stdin)
own = d.get("own_monitoring")
if not isinstance(own, dict) or own.get("on") is not want:
    sys.exit("ERROR: the module resolver did not read the switch")
meta = (d.get("meta") or {}).get("obs_full") or {}
if want:
    names = own.get("stops") or []
elif (d.get("enabled") or {}).get("obs_full"):
    names = meta.get("services") or []
else:
    names = []
names = sorted(str(n) for n in names)
if {"prometheus_ha", "alertmanager"} & set(names):
    sys.exit("ERROR: refusing to stop or start Prometheus or Alertmanager")
rule = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
profile = str(meta.get("compose_profile") or "")
if any(not rule.fullmatch(n) for n in names) or (names and not rule.fullmatch(profile)):
    sys.exit("ERROR: unexpected service or profile name from the module resolver")
print(profile)
print(" ".join(names))
' "${WANT}")" || rc=$?
((rc == 0)) || exit 1
PROFILE="$(sed -n 1p <<<"${DECIDED}")"
read -r -a NAMES <<<"$(sed -n 2p <<<"${DECIDED}")"

# Persist the switch (only this key; .env is not sourced). The file holds the stack's secrets: it is
# written 0600 and keeps its owner, as the Go agent's stackenv.SetDotenvKey does (review P4).
set_flag() {
  local tmp
  tmp="$(mktemp "${ENV_FILE}.XXXXXX")" || exit 1
  chmod 600 "${tmp}" || { rm -f "${tmp}"; exit 1; }
  grep -v "^${KEY}=" "${ENV_FILE}" >"${tmp}" || true
  printf '%s=%s\n' "${KEY}" "$1" >>"${tmp}"
  chown --reference="${ENV_FILE}" "${tmp}" || {
    rm -f "${tmp}"
    echo "ERROR: could not keep the owner of ${ENV_FILE}; the saved switch is unchanged" >&2
    exit 1
  }
  mv -f "${tmp}" "${ENV_FILE}" || { rm -f "${tmp}"; exit 1; }
}

# Exit 1 on any compose failure: exit 3 means only the Q3 refusal to the agent.
compose() {
  "${AMASTAN_COMPOSE[@]}" --profile "${PROFILE}" "$@" >&2 || {
    echo "ERROR: docker compose $1 failed; the saved switch is unchanged" >&2
    exit 1
  }
}

STOPPED=""
STARTED=""
if ((${#NAMES[@]} > 0)); then
  if [[ "${WANT}" == "1" ]]; then
    compose stop "${NAMES[@]}"
    compose rm -f "${NAMES[@]}"
    STOPPED="${NAMES[*]}"
  else
    compose up -d --no-deps "${NAMES[@]}"
    STARTED="${NAMES[*]}"
  fi
fi
set_flag "${WANT}"

clean_env /usr/bin/python3 -I -c '
import json, sys
print(json.dumps({"state": sys.argv[1], "stopped": sys.argv[2].split(), "started": sys.argv[3].split()}))
' "$1" "${STOPPED}" "${STARTED}"
