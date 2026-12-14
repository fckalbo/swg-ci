# shellcheck shell=bash
# F-133: put an Authorization header in a 0600 temp file so curl/ssh never take the
# secret on argv. Source from lab scripts; call amastan_bearer_hdr / amastan_bearer_hdr_cleanup.
#
#   source "${ROOT}/scripts/lib/amastan-bearer-hdr.sh"
#   hdr="$(amastan_bearer_hdr "$TOKEN")"          # scheme defaults to Bearer
#   hdr="$(amastan_bearer_hdr "$GITHUB_TOKEN" token)"
#   curl -H @"$hdr" ...
#   amastan_bearer_hdr_cleanup                    # or rely on EXIT trap
#
# Files live in the per-process private directory of amastan-secret-root.sh, which the EXIT trap
# removes even when the file was created inside `$( )` (CTO Wave 3 self-audit, P2).

# shellcheck source=scripts/lib/amastan-secret-root.sh
source "${BASH_SOURCE[0]%/*}/amastan-secret-root.sh" || return 1

amastan_bearer_hdr() {
  local token="${1-}" scheme="${2:-Bearer}" f
  amastan_secret_root_init || return 1
  f="$(umask 077; mktemp "${AMASTAN_SECRET_ROOT}/hdr.XXXXXX")" || return 1
  chmod 600 "${f}"
  if [[ -n "${token}" ]]; then
    printf 'Authorization: %s %s\n' "${scheme}" "${token}" >"${f}"
  else
    : >"${f}"
  fi
  printf '%s' "${f}"
}

# Removes every secret file this process created (the whole private directory).
amastan_bearer_hdr_cleanup() {
  amastan_secret_root_cleanup
}
