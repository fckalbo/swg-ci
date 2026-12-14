# Shared helper: capture current FF_* env and restore on EXIT (PR30 hygiene / merge-87).
# Usage:
#   source "$(dirname "$0")/lib-ff-exit-trap.sh"
#   ff_trap_capture FF_PROXY_COMPLIANCE_VISIBILITY FF_DNS_BLOCKING_ENABLED
#   export FF_PROXY_COMPLIANCE_VISIBILITY=true
#   ...
# On EXIT (or explicit ff_trap_restore), prior values are re-exported and printed.
# Does not recreate containers — callers that changed compose env must recreate/restart
# themselves after restore if they want Community-off on the running stack.

_FF_TRAP_VARS=()
_FF_TRAP_VALS=()

ff_trap_capture() {
  local v
  for v in "$@"; do
    _FF_TRAP_VARS+=("$v")
    # shellcheck disable=SC2086
    _FF_TRAP_VALS+=("${!v-}")
  done
  trap 'ff_trap_restore' EXIT
}

ff_trap_restore() {
  local i n=${#_FF_TRAP_VARS[@]}
  for ((i = 0; i < n; i++)); do
    local name="${_FF_TRAP_VARS[$i]}"
    local val="${_FF_TRAP_VALS[$i]}"
    if [[ -z "$val" ]]; then
      unset "$name" 2>/dev/null || true
      echo "FF_TRAP: unset $name"
    else
      export "$name=$val"
      echo "FF_TRAP: restore $name=$val"
    fi
  done
  trap - EXIT
}
