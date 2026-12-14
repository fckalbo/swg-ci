# shellcheck shell=bash
# F-133 (CTO Wave 3 self-audit, P2): one private 0700 directory per sourcing process for every
# secret file the helpers write (amastan-bearer-hdr.sh, amastan-secret-env.sh), removed by an EXIT
# trap. The helpers are called as `x="$(helper ...)"`: that subshell cannot hand a file list back
# to the caller, so cleanup removes the directory, which the subshell inherited by variable.
# A child bash that sources a helper again gets its own directory and trap (owner PID checked;
# the variables are never exported), so it cannot delete its parent's files.

amastan_secret_root_init() {
  if [[ -n "${AMASTAN_SECRET_ROOT:-}" && "${AMASTAN_SECRET_ROOT_PID:-}" == "$$" && -d "${AMASTAN_SECRET_ROOT}" ]]; then
    return 0
  fi
  local d
  d="$(umask 077; mktemp -d "${TMPDIR:-/tmp}/amastan-secret.XXXXXX")" || {
    echo "amastan secret helpers: cannot create a private temp directory" >&2
    return 1
  }
  chmod 700 "${d}"
  AMASTAN_SECRET_ROOT="${d}"
  AMASTAN_SECRET_ROOT_PID="$$"
  export -n AMASTAN_SECRET_ROOT AMASTAN_SECRET_ROOT_PID
}

amastan_secret_root_cleanup() {
  if [[ -n "${AMASTAN_SECRET_ROOT:-}" && "${AMASTAN_SECRET_ROOT_PID:-}" == "$$" ]]; then
    rm -rf -- "${AMASTAN_SECRET_ROOT}"
    AMASTAN_SECRET_ROOT=""
  fi
}

amastan_secret_root_init || return 1

# Idempotent per process: chain with an existing EXIT trap when present.
if [[ "${AMASTAN_SECRET_TRAP_PID:-}" != "$$" ]]; then
  AMASTAN_SECRET_TRAP_PID=$$
  export -n AMASTAN_SECRET_TRAP_PID
  _amastan_existing_exit_trap="$(trap -p EXIT 2>/dev/null || true)"
  if [[ "${_amastan_existing_exit_trap}" =~ trap\ --\ \'([^\']*)\'\ EXIT ]]; then
    # shellcheck disable=SC2064
    trap "amastan_secret_root_cleanup; ${BASH_REMATCH[1]}" EXIT
  elif [[ "${_amastan_existing_exit_trap}" =~ trap\ --\ \"([^\"]*)\"\ EXIT ]]; then
    # shellcheck disable=SC2064
    trap "amastan_secret_root_cleanup; ${BASH_REMATCH[1]}" EXIT
  else
    trap 'amastan_secret_root_cleanup' EXIT
  fi
  unset _amastan_existing_exit_trap
fi
