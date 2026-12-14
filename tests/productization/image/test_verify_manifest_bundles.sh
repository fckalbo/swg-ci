#!/usr/bin/env bash
# build-qcow2.sh verify_manifest_bundles_complete must run under `set -u` (release builds
# reuse an existing bundle through it). Regression: `local dir=$1 manifest="$dir/…"`
# expanded $dir before it was assigned → "dir: unbound variable" on every release build.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="$REPO_ROOT/scripts/productization/image/build-qcow2.sh"
die() { printf 'test_verify_manifest_bundles: %s\n' "$*" >&2; exit 1; }
fn=$(sed -n '/^verify_manifest_bundles_complete() {$/,/^}$/p' "$SRC")
[[ -n $fn ]] || die "function not found in build-qcow2.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/vmb.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/b"
printf '{"git_ref":"50493caf37c29e5bdddd285564a98ae6d7153811","images":[{"image":"redis:8","bundle":"redis-master.tar.zst"}]}\n' >"$tmp/b/manifest.json"
: >"$tmp/b/redis-master.tar.zst"
bash -c "set -euo pipefail; REPO_ROOT='$REPO_ROOT'; die() { echo \"\$*\" >&2; exit 1; }; $fn; verify_manifest_bundles_complete '$tmp/b'" \
  || die "expected PASS for a complete bundle"
rm -f "$tmp/b/redis-master.tar.zst"
if bash -c "set -euo pipefail; REPO_ROOT='$REPO_ROOT'; die() { echo \"\$*\" >&2; exit 1; }; $fn; verify_manifest_bundles_complete '$tmp/b'" 2>/dev/null; then
  die "expected FAIL when an image has no bundle file"
fi
echo "test_verify_manifest_bundles: OK"
