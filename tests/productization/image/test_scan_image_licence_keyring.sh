#!/usr/bin/env bash
# W8 LICENCE KID (CTO ruling): scan-image-secrets.sh fails a Community image whose licence keyring is not
# exactly amastan-2026-2.pub (the founder's licence key). Lite and editionless images keep today's rule
# (Lite frozen; FINDING LITE-OLD-KID).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCANNER="$REPO_ROOT/scripts/productization/scan-image-secrets.sh"
die() { printf 'test_scan_image_licence_keyring: %s\n' "$*" >&2; exit 1; }
[[ -x $SCANNER ]] || die "scanner not executable"

tmpdir=""
cleanup() { [[ -n $tmpdir ]] && rm -rf "$tmpdir"; }
trap cleanup EXIT

# tree EDITION FILE... : a clean image tree whose keyring holds FILE...; EDITION "" writes no edition file.
tree() {
  local edition=$1 f
  shift
  [[ -n $tmpdir ]] && rm -rf "$tmpdir"
  tmpdir=$(mktemp -d)
  mkdir -p "$tmpdir/opt/amastan/config/license/keyring" "$tmpdir/etc/amastan" "$tmpdir/etc/ssh"
  printf 'example\n' >"$tmpdir/opt/amastan/.env.example"
  touch "$tmpdir/etc/machine-id"
  [[ -z $edition ]] || printf '%s\n' "$edition" >"$tmpdir/etc/amastan/edition"
  for f in "$@"; do printf 'pub\n' >"$tmpdir/opt/amastan/config/license/keyring/$f"; done
}

expect_pass() {
  "$SCANNER" "$tmpdir" >/dev/null 2>&1 || { "$SCANNER" "$tmpdir" >&2 || true; die "expected PASS: $1"; }
  printf 'OK pass: %s\n' "$1"
}

expect_fail() {
  local out
  if out=$("$SCANNER" "$tmpdir" 2>&1); then die "expected FAIL: $1"; fi
  [[ $out == *"Community image licence keyring must hold only amastan-2026-2.pub"* ]] || {
    printf '%s\n' "$out" >&2
    die "FAIL message mismatch: $1"
  }
  printf 'OK fail: %s\n' "$1"
}

tree community amastan-2026-2.pub
expect_pass "community: only the founder key"

tree community amastan-2026-1.pub
expect_fail "community: only the old kid"

tree community amastan-2026-1.pub amastan-2026-2.pub
expect_fail "community: founder key plus the old kid"

tree community amastan-2026-2.pub notes.txt
expect_fail "community: founder key plus another file"

tree community
expect_fail "community: empty keyring"

tree community
rmdir "$tmpdir/opt/amastan/config/license/keyring"
expect_fail "community: no keyring directory"

tree community amastan-2026-2.pub
rm "$tmpdir/opt/amastan/config/license/keyring/amastan-2026-2.pub"
ln -s /dev/null "$tmpdir/opt/amastan/config/license/keyring/amastan-2026-2.pub"
expect_fail "community: founder key name as a symlink"

tree lite amastan-2026-1.pub
expect_pass "lite: keyring unchanged (amastan-2026-1)"

tree "" amastan-2026-1.pub
expect_pass "editionless: keyring unchanged"

printf 'test_scan_image_licence_keyring: OK\n'
