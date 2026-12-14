#!/usr/bin/env bash
# F-186: a missing preload manifest is an error (the manifest is shipped on an image).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LIB="$REPO_ROOT/scripts/release/lib-verify-preloaded-images.sh"
ME=test_preload_manifest_missing
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

W=$(mktemp -d "${TMPDIR:-/tmp}/preload-missing.XXXXXX")
trap 'rm -rf "$W"' EXIT
missing="$W/no-such-manifest.json"

out=$(mktemp)
set +e
(
  set -euo pipefail
  # shellcheck source=scripts/release/lib-verify-preloaded-images.sh
  source "$LIB"
  amastan_verify_docker_images_present "$missing"
) >"$out" 2>&1
rc=$?
set -e
[[ $rc -ne 0 ]] || {
  sed 's/^/    /' "$out" >&2
  die "amastan_verify_docker_images_present returned 0 for a missing manifest"
}
grep -qiE 'manifest|missing|not found|no such' "$out" || {
  sed 's/^/    /' "$out" >&2
  die "missing-manifest error did not name the problem"
}

set +e
(
  set -euo pipefail
  # shellcheck source=scripts/release/lib-verify-preloaded-images.sh
  source "$LIB"
  amastan_verify_manifest_bundle_files "$missing" "$W"
) >"$out" 2>&1
rc=$?
set -e
[[ $rc -ne 0 ]] || {
  sed 's/^/    /' "$out" >&2
  die "amastan_verify_manifest_bundle_files returned 0 for a missing manifest"
}

printf '%s: OK\n' "$ME"
