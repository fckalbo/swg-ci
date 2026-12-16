#!/usr/bin/env bash
# Mint per-box Pomerium shared_secret, cookie_secret, and OIDC client secret once
# (Setup / first boot). Refuse to share constants across appliances.
#
# Usage:
#   ./scripts/appliance/ensure-pomerium-secrets.sh           # mint if missing
#   ./scripts/appliance/ensure-pomerium-secrets.sh --rotate  # replace all three
#
# Writes 0600 files under config/pomerium/secrets/ and mirrors oidc_client_secret
# to config/pomerium/oidc-client-secret for the compose POMERIUM_OIDC_CLIENT_SECRET_FILE path.
# Never prints secret values.
#
# Rotation: stop Pomerium, run with --rotate, re-register the Keycloak client secret
# (scripts/identity/keycloak_configure_pomerium.py --secret-file …), re-render config,
# start Pomerium. Existing sessions are invalidated (shared/cookie secrets change).
set -euo pipefail

ROOT="${SWG_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
SECRETS_DIR="${POMERIUM_SECRETS_DIR:-${ROOT}/config/pomerium/secrets}"
LEGACY_OIDC="${ROOT}/config/pomerium/oidc-client-secret"
ROTATE=0
ME=ensure-pomerium-secrets

for arg in "$@"; do
  case "$arg" in
    --rotate) ROTATE=1 ;;
    -h|--help)
      echo "Usage: $ME [--rotate]"
      exit 0
      ;;
    *)
      echo "${ME}: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

_mint_b64_32() {
  # Pomerium expects base64-encoded 32-byte secrets.
  openssl rand -base64 32 | tr -d '\n'
}

_mint_oidc() {
  # URL-safe token comparable in length to Keycloak client secrets.
  openssl rand -base64 48 | tr -d '\n=+/' | cut -c1-43
}

_write_secret() {
  local path="$1" value="$2"
  local dir tmp
  dir="$(dirname "$path")"
  mkdir -p "$dir"
  chmod 0700 "$dir" 2>/dev/null || true
  tmp="$(mktemp "${dir}/.secret.XXXXXX")"
  (umask 077 && printf '%s\n' "$value" >"$tmp")
  chmod 0600 "$tmp"
  mv -f "$tmp" "$path"
  chmod 0600 "$path"
}

_need_mint() {
  local name="$1"
  local path="${SECRETS_DIR}/${name}"
  if [[ "$ROTATE" -eq 1 ]]; then
    return 0
  fi
  if [[ ! -f "$path" ]]; then
    return 0
  fi
  local val
  val="$(tr -d '\n' <"$path" 2>/dev/null || true)"
  if [[ -z "$val" || ${#val} -lt 24 ]]; then
    return 0
  fi
  return 1
}

mkdir -p "$SECRETS_DIR"
chmod 0700 "$SECRETS_DIR" 2>/dev/null || true

minted=0
if _need_mint shared_secret; then
  _write_secret "${SECRETS_DIR}/shared_secret" "$(_mint_b64_32)"
  minted=1
fi
if _need_mint cookie_secret; then
  _write_secret "${SECRETS_DIR}/cookie_secret" "$(_mint_b64_32)"
  minted=1
fi
if _need_mint oidc_client_secret; then
  _write_secret "${SECRETS_DIR}/oidc_client_secret" "$(_mint_oidc)"
  minted=1
fi

# Mirror OIDC secret to the compose-mounted legacy path (same value, 0600).
if [[ -f "${SECRETS_DIR}/oidc_client_secret" ]]; then
  _write_secret "$LEGACY_OIDC" "$(tr -d '\n' <"${SECRETS_DIR}/oidc_client_secret")"
fi

if [[ "$ROTATE" -eq 1 ]]; then
  echo "${ME}: rotated shared_secret, cookie_secret, oidc_client_secret under ${SECRETS_DIR}"
elif [[ "$minted" -eq 1 ]]; then
  echo "${ME}: minted missing Pomerium secrets under ${SECRETS_DIR}"
else
  echo "${ME}: kept existing secrets under ${SECRETS_DIR}"
fi
