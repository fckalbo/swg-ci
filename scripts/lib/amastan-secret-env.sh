# shellcheck shell=bash
# F-133: put KEY=value secrets in a 0600 file under a 0700 private dir so
# docker/redis/ssh never take the secret on argv.
#
#   source "${ROOT}/scripts/lib/amastan-secret-env.sh"
#   envf="$(amastan_env_file "REDISCLI_AUTH=${pass}" "JWT=${jwt}")"
#   docker exec --env-file "${envf}" …
#   amastan_docker_redis_cli [-i] CONTAINER [redis-cli args…]
#   amastan_secret_env_cleanup   # or rely on EXIT trap
#
# Files live in the per-process private directory of amastan-secret-root.sh, which the EXIT trap
# removes even when the file was created inside `$( )` (CTO Wave 3 self-audit, P2).

# shellcheck source=scripts/lib/amastan-secret-root.sh
source "${BASH_SOURCE[0]%/*}/amastan-secret-root.sh" || return 1

# A private 0700 directory inside the per-process root; print its path.
amastan_secret_dir() {
  local d
  amastan_secret_root_init || return 1
  d="$(umask 077; mktemp -d "${AMASTAN_SECRET_ROOT}/d.XXXXXX")" || return 1
  chmod 700 "${d}"
  printf '%s' "${d}"
}

# Write KEY=value args into a 0600 env file; print the path.
amastan_env_file() {
  local d f kv
  d="$(amastan_secret_dir)" || return 1
  f="${d}/env"
  (umask 077; : >"${f}")
  chmod 600 "${f}"
  for kv in "$@"; do
    printf '%s\n' "${kv}" >>"${f}"
  done
  printf '%s' "${f}"
}

# Removes every secret file this process created (the whole private directory).
amastan_secret_env_cleanup() {
  amastan_secret_root_cleanup
}

# Usage: amastan_docker_redis_cli [-i] CONTAINER [redis-cli args…]
# Password from REDISCLI_AUTH / REDIS_PASSWORD / REDIS_PASS / RPW / RP (never -a). The password
# file is removed as soon as redis-cli returns; the command's exit status is kept.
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
    local envf rc
    envf="$(amastan_env_file "REDISCLI_AUTH=${pass}")" || return 1
    docker exec "${docker_opts[@]}" --env-file "${envf}" "${container}" redis-cli --no-auth-warning "$@"
    rc=$?
    rm -rf -- "${envf%/env}"
    return "${rc}"
  else
    docker exec "${docker_opts[@]}" "${container}" redis-cli "$@"
  fi
}
