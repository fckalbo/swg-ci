# shellcheck shell=bash
# F-133: put an Authorization header in a 0600 temp file so curl/ssh never take the
# secret on argv. Source from lab scripts; call amastan_bearer_hdr / amastan_bearer_hdr_cleanup.
#
#   source "${ROOT}/scripts/lib/amastan-bearer-hdr.sh"
#   hdr="$(amastan_bearer_hdr "$TOKEN")"          # scheme defaults to Bearer
#   hdr="$(amastan_bearer_hdr "$GITHUB_TOKEN" token)"
#   curl -H @"$hdr" ...
#   amastan_bearer_hdr_cleanup                    # or rely on EXIT trap

# shellcheck disable=SC2034
declare -a AMASTAN_BEARER_HDR_FILES=()

amastan_bearer_hdr() {
  local token="${1-}" scheme="${2:-Bearer}" f
  f="$(mktemp)"
  chmod 600 "${f}"
  if [[ -n "${token}" ]]; then
    printf 'Authorization: %s %s\n' "${scheme}" "${token}" >"${f}"
  else
    : >"${f}"
  fi
  AMASTAN_BEARER_HDR_FILES+=("${f}")
  printf '%s' "${f}"
}

amastan_bearer_hdr_cleanup() {
  local f
  for f in "${AMASTAN_BEARER_HDR_FILES[@]+"${AMASTAN_BEARER_HDR_FILES[@]}"}"; do
    rm -f "${f}"
  done
  AMASTAN_BEARER_HDR_FILES=()
}

# Idempotent EXIT hook: chain with an existing EXIT trap when present.
if [[ -z "${AMASTAN_BEARER_HDR_TRAP_SET:-}" ]]; then
  AMASTAN_BEARER_HDR_TRAP_SET=1
  _amastan_existing_exit_trap="$(trap -p EXIT 2>/dev/null || true)"
  if [[ "${_amastan_existing_exit_trap}" =~ trap\ --\ \'([^\']*)\'\ EXIT ]]; then
    # shellcheck disable=SC2064
    trap "amastan_bearer_hdr_cleanup; ${BASH_REMATCH[1]}" EXIT
  elif [[ "${_amastan_existing_exit_trap}" =~ trap\ --\ \"([^\"]*)\"\ EXIT ]]; then
    # shellcheck disable=SC2064
    trap "amastan_bearer_hdr_cleanup; ${BASH_REMATCH[1]}" EXIT
  else
    trap 'amastan_bearer_hdr_cleanup' EXIT
  fi
  unset _amastan_existing_exit_trap
fi
