#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/productization/amastan-test-env.sh
source "$REPO_ROOT/scripts/productization/amastan-test-env.sh"
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
MARKER=$DIR/marker
DISPOSABLE_VM_MARKER=$MARKER

must_fail() {
  if amastan_disposable_marker_valid; then
    echo "FAIL: expected invalid marker ($*)" >&2
    exit 1
  fi
}

must_fail "missing file"

if [[ ${EUID:-0} -eq 0 ]]; then
  install -o 1000 -g 1000 -m 0644 /dev/null "$MARKER"
else
  touch "$MARKER"
fi
must_fail "non-root-owned"

sudo install -o root -g root -m 0644 /dev/null "$MARKER"
amastan_disposable_marker_valid || { echo "FAIL: valid 0644 root marker rejected" >&2; exit 1; }

sudo install -o root -g root -m 0600 /dev/null "$MARKER"
amastan_disposable_marker_valid || { echo "FAIL: valid 0600 root marker rejected" >&2; exit 1; }

for mode in 602 606 622 642 666 664; do
  sudo install -o root -g root -m "$mode" /dev/null "$MARKER"
  must_fail "world/group-writable mode $mode"
done

sudo install -o root -g root -m 0644 /dev/null "$MARKER"
ln -sf "$MARKER" "$DIR/link"
export DISPOSABLE_VM_MARKER=$DIR/link
must_fail "symlink"

echo "OK: disposable marker validation cases"