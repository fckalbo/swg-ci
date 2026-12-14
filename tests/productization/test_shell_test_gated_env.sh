#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/productization/amastan-test-env.sh
source "$REPO_ROOT/scripts/productization/amastan-test-env.sh"
LIST="$REPO_ROOT/appliance-cli/internal/diskencrypt/amastan-test-env-vars.list"

while IFS= read -r v || [[ -n $v ]]; do
  v=${v%%#*}
  v=$(echo "$v" | tr -d '[:space:]')
  [[ -n $v ]] || continue
  export "$v=/tmp/injected-$$"
  amastan_strip_test_gated_env "$LIST"
  if [[ -n ${!v:-} ]]; then
    echo "FAIL: $v still set after strip without marker" >&2
    exit 1
  fi
  unset "$v" 2>/dev/null || true
done <"$LIST"

echo "OK: shell test-gated env strip"