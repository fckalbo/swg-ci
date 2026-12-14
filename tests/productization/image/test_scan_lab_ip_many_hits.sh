#!/usr/bin/env bash
# Pipefail SIGPIPE must not turn many lab-IP hits into a false PASS (build 19).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCANNER="$REPO_ROOT/scripts/productization/scan-image-secrets.sh"

die() { printf 'test_scan_lab_ip_many_hits: %s\n' "$*" >&2; exit 1; }

[[ -x $SCANNER ]] || die "scanner not executable"

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$tmpdir/opt/amastan/config/license/keyring" "$tmpdir/etc/amastan" "$tmpdir/etc/ssh"
: >"$tmpdir/etc/machine-id"
chmod 0644 "$tmpdir/etc/machine-id"
printf 'pub\n' >"$tmpdir/opt/amastan/config/license/keyring/amastan-2026-1.pub"

hits_dir="$tmpdir/opt/amastan/hits"
mkdir -p "$hits_dir"
for i in $(seq 1 3000); do
  printf '192.168.122.%d\n' "$((i % 256))" >"$hits_dir/file_$i.txt"
done

out=$(timeout 60 "$SCANNER" "$tmpdir" 2>&1) && die "expected FAIL with 3000 lab IP files"
[[ "$out" == *'192.168.122'* ]] || {
  printf '%s\n' "$out" >&2
  die "expected lab IP failure message"
}
printf 'test_scan_lab_ip_many_hits: OK\n'