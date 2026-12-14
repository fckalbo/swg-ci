# shellcheck shell=bash
# F-133: put KEY=value secrets in a 0600 file under a 0700 private dir so
# docker/redis/ssh never take the secret on argv.
#
#   source "${ROOT}/scripts/lib/amastan-secret-env.sh"
#   envf="$(amastan_env_file "REDISCLI_AUTH=${pass}" "JWT=${jwt}")"
#   docker exec --env-file "${envf}" …
#   amastan_docker_redis_cli [-i] CONTAINER [redis-cli args…]
#   amastan_secret_env_cleanup   # or rely on EXIT trap

# shellcheck disable=SC2034
declare -a AMASTAN_SECRET_DIRS=()

amastan_secret_dir() {
  local d
  d="$(mktemp -d "${TMPDIR:-/tmp}/amastan-secret.XXXXXX")"
  chmod 700 "${d}"
  AMASTAN_SECRET_DIRS+=("${d}")
  printf '%s' "${d}"
}

# Write KEY=value args into a 0600 env file; print the path.
amastan_env_file() {
  local d f kv
  d="$(amastan_secret_dir)"
  f="${d}/env"
  umask 077
  : >"${f}"
  chmod 600 "${f}"
  for kv in "$@"; do
    printf '%s\n' "${kv}" >>"${f}"
  done
  printf '%s' "${f}"
}

amastan_secret_env_cleanup() {
  local d
  for d in "${AMASTAN_SECRET_DIRS[@]+"${AMASTAN_SECRET_DIRS[@]}"}"; do
    rm -rf "${d}"
  done
  AMASTAN_SECRET_DIRS=()
}

# Usage: amastan_docker_redis_cli [-i] CONTAINER [redis-cli args…]
# Password from REDISCLI_AUTH / REDIS_PASSWORD / REDIS_PASS / RPW / RP (never -a).
amastan_docker_redis_cli() {
  local -a docker_opts=()
  while [[ "${1-}" == -i ]]; do
    docker_opts+=("-i")
    shift
  done
  local container="${1-}"
  if [[ -z "${container}" ]]; then
    echo "amastan_docker_redis_cli: container required" >&2
    return 2
  fi
  shift
  local pass="${REDISCLI_AUTH:-${REDIS_PASSWORD:-${REDIS_PASS:-${RPW:-${RP:-}}}}}"
  if [[ -n "${pass}" ]]; then
    local envf
    envf="$(amastan_env_file "REDISCLI_AUTH=${pass}")"
    docker exec "${docker_opts[@]}" --env-file "${envf}" "${container}" redis-cli --no-auth-warning "$@"
  else
    docker exec "${docker_opts[@]}" "${container}" redis-cli "$@"
  fi
}

if [[ -z "${AMASTAN_SECRET_ENV_TRAP_SET:-}" ]]; then
  AMASTAN_SECRET_ENV_TRAP_SET=1
  _amastan_secret_existing_exit="$(trap -p EXIT 2>/dev/null || true)"
  if [[ "${_amastan_secret_existing_exit}" =~ trap\ --\ \'([^\']*)\'\ EXIT ]]; then
    # shellcheck disable=SC2064
    trap "amastan_secret_env_cleanup; ${BASH_REMATCH[1]}" EXIT
  elif [[ "${_amastan_secret_existing_exit}" =~ trap\ --\ \"([^\"]*)\"\ EXIT ]]; then
    # shellcheck disable=SC2064
    trap "amastan_secret_env_cleanup; ${BASH_REMATCH[1]}" EXIT
  else
    trap 'amastan_secret_env_cleanup' EXIT
  fi
  unset _amastan_secret_existing_exit
fi
