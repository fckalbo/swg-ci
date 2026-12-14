#!/usr/bin/env bash
# ForceCommand-safe: report whether lab .env secrets exist (no secret values).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
for f in .env .env.lab config/sku/active.env; do
  if [[ -f "$f" ]]; then
    echo "PRESENT $f ($(wc -c <"$f") bytes)"
  else
    echo "MISSING $f"
  fi
done
if [[ -f .env ]]; then
  for k in ADMIN_DEV_PASSWORD ADMIN_PASSWORD_HASH REDIS_PASSWORD MONGODB_ROOT_PASSWORD; do
    if grep -qE "^${k}=" .env; then
      echo "HAS $k"
    else
      echo "NO $k"
    fi
  done
fi
