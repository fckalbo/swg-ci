#!/usr/bin/env bash
# ForceCommand-safe: ensure .env has ADMIN_DEV_PASSWORD for compose ?required.
# Does not print or change an existing value.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENVF="${ROOT}/.env"
[[ -f "$ENVF" ]] || { echo "MISSING .env" >&2; exit 1; }
if grep -qE '^ADMIN_DEV_PASSWORD=' "$ENVF"; then
  echo "OK: ADMIN_DEV_PASSWORD already set"
  exit 0
fi
# Lab HA uses ADMIN_PASSWORD_HASH; this key is only for compose interpolation.
printf '\n# Lab compose interpolation (not used when ADMIN_PASSWORD_HASH is set)\nADMIN_DEV_PASSWORD=lab-compose-placeholder\n' >>"$ENVF"
echo "OK: appended ADMIN_DEV_PASSWORD placeholder"
