#!/usr/bin/env bash
# Compatibility stub — trust-all is lab-only and refused in production.
# Canonical path: scripts/appliance/lab-only/install-lab-pilot-trust-all.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# Caller-exported ENVIRONMENT wins over .env (production refuse must be enforceable).
_caller_env="${ENVIRONMENT:-${SWG_ENVIRONMENT:-}}"
_file_env=""
if [[ -f "${ROOT}/.env" ]]; then
  _file_env="$(grep -E '^(ENVIRONMENT|SWG_ENVIRONMENT)=' "${ROOT}/.env" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"' || true)"
fi
_env="$(echo "${_caller_env:-${_file_env}}" | tr '[:upper:]' '[:lower:]')"
case "${_env}" in
  production|prod)
    echo "REFUSED: install-lab-pilot-trust-all is lab-only and must not run when ENVIRONMENT=production." >&2
    echo "Use Admin UI Certificates to download the MITM CA, or MDM/GPO to distribute ca.crt." >&2
    exit 2
    ;;
esac
exec "${ROOT}/scripts/appliance/lab-only/install-lab-pilot-trust-all.sh" "$@"
