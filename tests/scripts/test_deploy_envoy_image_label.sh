#!/usr/bin/env bash
# W2-N review: deploy compares amastan.envoy.sources_sha256 on the image, not the stamp file alone.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
die() { printf 'test_deploy_envoy_image_label: %s\n' "$*" >&2; exit 1; }
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$tmpdir/bin"
cat >"$tmpdir/bin/docker" <<'FAKE'
#!/bin/sh
log="${DOCKER_LOG:-/dev/null}"
echo "$@" >>"$log"
if [ "$1" = image ] && [ "$2" = inspect ]; then
  if echo "$@" | grep -q 'missing-envoy'; then exit 1; fi
  if echo "$@" | grep -q 'stale-envoy'; then
    printf '%s' "old-sources-sha"
    exit 0
  fi
  if echo "$@" | grep -q 'fresh-envoy'; then
    printf '%s' "correct-sha"
    exit 0
  fi
fi
if [ "$1" = build ] || [ "$1" = tag ]; then exit 0; fi
exit 0
FAKE
chmod +x "$tmpdir/bin/docker"
export PATH="$tmpdir/bin:$PATH"
export DOCKER_LOG="$tmpdir/docker.log"
# shellcheck source=/dev/null
source "$REPO_ROOT/scripts/appliance/lib-envoy-image-build.sh"
want=$(amastan_envoy_sources_sha "$REPO_ROOT")
[ -n "$want" ] || die "empty sources sha"
amastan_envoy_image_needs_rebuild missing-envoy "$want" || die "missing image should need rebuild"
amastan_envoy_image_needs_rebuild stale-envoy "$want" || die "stale label should need rebuild"
if amastan_envoy_image_needs_rebuild fresh-envoy correct-sha; then
  die "correct label should not need rebuild"
fi
printf 'test_deploy_envoy_image_label: OK\n'