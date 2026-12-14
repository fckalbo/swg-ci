#!/usr/bin/env bash
# SCAN_LIVE_BUILD_USER=packer in-build exemptions (99-sanitize before shutdown_command).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCANNER="$REPO_ROOT/scripts/productization/scan-image-secrets.sh"

die() { printf 'test_scan_live_build_user: %s\n' "$*" >&2; exit 1; }

[[ -x $SCANNER ]] || die "scanner not executable"

make_inbuild_tree() {
  local base=$1
  mkdir -p "$base/opt/amastan/config/license/keyring" "$base/etc/amastan" "$base/etc/ssh"
  mkdir -p "$base/home/packer/.ssh"
  printf 'example\n' >"$base/opt/amastan/.env.example"
  printf 'pub\n' >"$base/opt/amastan/config/license/keyring/amastan-2026-1.pub"
  : >"$base/etc/machine-id"
  chmod 0644 "$base/etc/machine-id"
  printf 'packer:x:1000:1000::/home/packer:/bin/bash\n' >>"$base/etc/passwd"
  : >"$base/home/packer/.ssh/authorized_keys"
}

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

make_inbuild_tree "$tmpdir"
if SCAN_LIVE_BUILD_USER=packer "$SCANNER" "$tmpdir" >/dev/null; then
  printf 'OK: live build user exemption passes\n'
else
  die "expected PASS with SCAN_LIVE_BUILD_USER=packer"
fi

make_inbuild_tree "$tmpdir"
if out=$("$SCANNER" "$tmpdir" 2>&1); then
  die "expected FAIL without SCAN_LIVE_BUILD_USER"
fi
[[ "$out" == *'authorized_keys present at /home/packer'* ]] || {
  printf '%s\n' "$out" >&2
  die "expected authorized_keys path under /home/packer"
}
printf 'OK: no exemption fails on packer authorized_keys\n'

make_inbuild_tree "$tmpdir"
mkdir -p "$tmpdir/root/.ssh"
: >"$tmpdir/root/.ssh/authorized_keys"
if out=$(SCAN_LIVE_BUILD_USER=packer "$SCANNER" "$tmpdir" 2>&1); then
  die "expected FAIL for /root/.ssh/authorized_keys with exemption"
fi
[[ "$out" == *'authorized_keys present at /root/.ssh/authorized_keys'* ]] || {
  printf '%s\n' "$out" >&2
  die "expected fail to name /root/.ssh/authorized_keys"
}
printf 'OK: root authorized_keys still fails with exemption\n'

# Live builds call the scanner with ROOT=/ (trailing slash). Relative paths must still
# match the exemptions: a ROOT of "$tmpdir/" behaves the same way.
rm -rf "$tmpdir/root"
make_inbuild_tree "$tmpdir"
if ! out=$(SCAN_LIVE_BUILD_USER=packer "$SCANNER" "$tmpdir/" 2>&1); then
  printf '%s\n' "$out" >&2
  die "expected PASS with ROOT ending in / and SCAN_LIVE_BUILD_USER=packer"
fi
printf 'OK: exemption holds when ROOT ends in /\n'

make_inbuild_tree "$tmpdir"
mkdir -p "$tmpdir/opt/amastan/scripts/productization"
cp "$SCANNER" "$tmpdir/opt/amastan/scripts/productization/scan-image-secrets.sh"
if ! out=$(SCAN_LIVE_BUILD_USER=packer "$SCANNER" "$tmpdir/" 2>&1); then
  printf '%s\n' "$out" >&2
  die "expected the shipped scanner to be exempt from its own lab-IP check when ROOT ends in /"
fi
printf 'OK: shipped scanner exempt when ROOT ends in /\n'
rm -rf "$tmpdir/opt/amastan/scripts"

grep -q 'SCAN_LIVE_BUILD_USER=packer' "$REPO_ROOT/packaging/image/scripts/99-sanitize.sh" || \
  die "99-sanitize must pass SCAN_LIVE_BUILD_USER=packer to scanner"

printf 'test_scan_live_build_user: OK\n'