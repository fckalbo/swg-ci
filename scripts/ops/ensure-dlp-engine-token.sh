#!/usr/bin/env bash
# Ensure DLP_ENGINE_INTERNAL_TOKEN in repo-root .env (mode 600). Never prints the secret, and
# never puts it in the arguments or the environment of a program (lib-dotenv-token.sh: bash
# builtins only).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/ops/lib-dotenv-token.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-dotenv-token.sh"
ME=ensure-dlp-engine-token
ENV_FILE="${SWG_ENV_FILE:-${ROOT}/.env}"
KEY=DLP_ENGINE_INTERNAL_TOKEN
MIN_LEN=32

dotenv_read "${KEY}" "${ENV_FILE}"
existing="${DOTENV_VALUE}"
if dotenv_token_is_strong "${existing}" "${MIN_LEN}" lab-dlp-engine-token; then
  chmod 600 "${ENV_FILE}" 2>/dev/null || true
  echo "${ME}: kept existing value in ${ENV_FILE}"
  exit 0
fi

dotenv_new_token
dotenv_write "${ME}" "${KEY}" "${ENV_FILE}" "${DOTENV_NEW_TOKEN}"
if [[ -n "${existing}" ]]; then
  echo "${ME}: replaced weak or placeholder token in ${ENV_FILE}"
else
  echo "${ME}: generated token in ${ENV_FILE}"
fi
