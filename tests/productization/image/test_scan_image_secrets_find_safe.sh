#!/usr/bin/env bash
# scan-image-secrets must not hang on FIFOs (live ROOT=/ hits /proc); use find -xdev -type f.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCANNER="$REPO_ROOT/scripts/productization/scan-image-secrets.sh"
TIMEOUT_SECS=15

die() { printf 'test_scan_image_secrets_find_safe: %s\n' "$*" >&2; exit 1; }

[[ -x $SCANNER ]] || die "scanner not executable"
command -v timeout >/dev/null 2>&1 || die "timeout(1) required"

make_clean_tree() {
  local base=$1
  rm -rf "$base"
  mkdir -p "$base/opt/amastan/config/license/keyring" "$base/etc/amastan" "$base/etc/ssh" "$base/proc"
  printf 'example\n' >"$base/opt/amastan/.env.example"
  printf 'pub\n' >"$base/opt/amastan/config/license/keyring/amastan-2026-1.pub"
  : >"$base/etc/machine-id"
  chmod 0644 "$base/etc/machine-id"
}

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

make_clean_tree "$tmpdir"
mkfifo "$tmpdir/proc/kmsg"
if ! timeout "$TIMEOUT_SECS" "$SCANNER" "$tmpdir" >/dev/null; then
  die "clean tree with FIFO should PASS within ${TIMEOUT_SECS}s"
fi
printf 'OK: FIFO under fake root does not hang scan\n'

make_clean_tree "$tmpdir"
mkfifo "$tmpdir/proc/kmsg"
printf 'ADMIN_DEV_PASSWORD=plant\n' >"$tmpdir/opt/amastan/secret.yaml"
out=$(timeout "$TIMEOUT_SECS" "$SCANNER" "$tmpdir" 2>&1) && die "expected FAIL for planted literal"
[[ "$out" == *'ADMIN_DEV_PASSWORD'* ]] || {
  printf '%s\n' "$out" >&2
  die "expected ADMIN_DEV_PASSWORD fail message"
}
printf 'OK: planted literal fails within timeout\n'

printf 'test_scan_image_secrets_find_safe: OK\n'