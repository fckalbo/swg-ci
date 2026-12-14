#!/usr/bin/env bash
# Every config/sku/*.env is read two ways: by docker compose (--env-file) and by bash
# (`set -a; source`, in lib-community-compose.sh and appliance-cli stackenv). A value
# with a space must be quoted, or bash runs the second word as a command.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fail=0
for f in "$ROOT"/config/sku/*.env; do
  if ! out=$(env -i PATH="$PATH" bash -c 'set -euo pipefail; set -a; source "$1"' _ "$f" 2>&1); then
    printf 'FAIL: %s is not bash-sourceable: %s\n' "${f#$ROOT/}" "$out" >&2
    fail=1
  fi
done
[[ $fail -eq 0 ]] || exit 1
echo "OK: test-sku-env-sourceable"
