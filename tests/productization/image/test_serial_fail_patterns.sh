#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=scripts/productization/image/lib-packer-build.sh
source "$REPO_ROOT/scripts/productization/image/lib-packer-build.sh"

FIXTURES="$REPO_ROOT/tests/productization/image/fixtures"
GOOD="$FIXTURES/serial-subiquity-good.txt"
GOOD_RETRY="$FIXTURES/serial-subiquity-retried-download.txt"
BAD_BOOT="$FIXTURES/serial-subiquity-bootloader-fail.txt"
BAD_EARLY="$FIXTURES/serial-subiquity-early-127.txt"

die() { printf 'test_serial_fail_patterns: %s\n' "$*" >&2; exit 1; }

[[ -f $GOOD && -f $GOOD_RETRY && -f $BAD_BOOT && -f $BAD_EARLY ]] || die "missing fixtures"

for good in "$GOOD" "$GOOD_RETRY"; do
  if amastan_serial_log_shows_failure "$good"; then
    die "good excerpt must not match failure patterns: $good"
  fi
done

for bad in "$BAD_BOOT" "$BAD_EARLY"; do
  amastan_serial_log_shows_failure "$bad" || die "bad excerpt must match failure patterns: $bad"
done

printf 'test_serial_fail_patterns: OK\n'