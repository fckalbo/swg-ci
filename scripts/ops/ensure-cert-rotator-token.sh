#!/usr/bin/env bash
# Ensure CERT_ROTATOR_API_TOKEN in repo-root .env (mode 600) and mirror it into
# secrets/cert-rotator.env (mode 0600, owner 10004) — the file the rotator env_file mounts.
# Never prints the secret, and never puts it in the arguments or the environment of a program
# (lib-dotenv-token.sh: bash builtins only).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/ops/lib-dotenv-token.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-dotenv-token.sh"
ME=ensure-cert-rotator-token
ENV_FILE="${SWG_ENV_FILE:-${ROOT}/.env}"
SECRET_FILE="${ROOT}/secrets/cert-rotator.env"
KEY=CERT_ROTATOR_API_TOKEN
MIN_LEN=32
ROT_UID="${CERT_ROTATOR_UID:-10004}"

# Same line as prep_write_service_secrets writes for this key (same quoting rule).
_write_secrets_file() {
  local token="$1"
  dotenv_env_line "${ME}" "${KEY}" "${token}"
  mkdir -p "${ROOT}/secrets"
  local tmp
  tmp="$(mktemp "${ROOT}/secrets/.cert-rotator.env.XXXXXX")"
  chmod 600 "${tmp}"
  printf '%s\n' "${DOTENV_ENV_LINE}" >"${tmp}"
  if chown "${ROT_UID}:${ROT_UID}" "${tmp}" 2>/dev/null; then
    :
  fi
  mv -f "${tmp}" "${SECRET_FILE}"
}

dotenv_read "${KEY}" "${ENV_FILE}"
existing="${DOTENV_VALUE}"
if dotenv_token_is_strong "${existing}" "${MIN_LEN}" lab-cert-rotator-token; then
  chmod 600 "${ENV_FILE}" 2>/dev/null || true
  _write_secrets_file "${existing}"
  echo "${ME}: kept existing value in ${ENV_FILE}; wrote ${SECRET_FILE}"
  exit 0
fi

dotenv_new_token
dotenv_write "${ME}" "${KEY}" "${ENV_FILE}" "${DOTENV_NEW_TOKEN}"
_write_secrets_file "${DOTENV_NEW_TOKEN}"
if [[ -n "${existing}" ]]; then
  echo "${ME}: replaced weak or placeholder token in ${ENV_FILE}; wrote ${SECRET_FILE}"
else
  echo "${ME}: generated token in ${ENV_FILE}; wrote ${SECRET_FILE}"
fi
