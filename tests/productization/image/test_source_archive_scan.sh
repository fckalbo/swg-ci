#!/usr/bin/env bash
# Allowlisted git archive + scan-image-secrets on opt/amastan layout (CI gate).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=scripts/productization/image/lib-amastan-source-archive.sh
source "$REPO_ROOT/scripts/productization/image/lib-amastan-source-archive.sh"

die() { printf 'test_source_archive_scan: %s\n' "$*" >&2; exit 1; }

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
archive="$tmpdir/amastan-source.tar"
ref=$(git -C "$REPO_ROOT" rev-parse HEAD)

amastan_git_archive_source "$ref" "$archive"
mkdir -p "$tmpdir/root/opt/amastan"
tar -xf "$archive" -C "$tmpdir/root/opt/amastan"

"$REPO_ROOT/scripts/productization/scan-image-secrets.sh" "$tmpdir/root" \
  || die "scan-image-secrets failed on allowlisted archive tree"

printf 'test_source_archive_scan: OK\n'