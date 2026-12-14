#!/usr/bin/env bash
# W2-N: deploy scripts rebuild envoy-a when Dockerfile.envoy or the entrypoint hash changes.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
die() { printf 'test_deploy_envoy_image_stamp: %s\n' "$*" >&2; exit 1; }
pass() { printf 'test_deploy_envoy_image_stamp: %s\n' "$*"; }

grep -q 'lib-envoy-image-build.sh' "$REPO_ROOT/scripts/appliance/deploy-lab-appliance-ha.sh" \
  || die "deploy-lab missing lib-envoy-image-build.sh"
grep -q 'amastan_ensure_envoy_images' "$REPO_ROOT/scripts/appliance/deploy-lab-appliance-ha.sh" \
  || die "deploy-lab missing amastan_ensure_envoy_images"
grep -q 'amastan_ensure_envoy_images' "$REPO_ROOT/scripts/appliance/deploy-appliance.sh" \
  || die "deploy-appliance.sh missing amastan_ensure_envoy_images"
grep -q 'amastan.envoy.sources_sha256' "$REPO_ROOT/Dockerfile.envoy" \
  || die "Dockerfile.envoy missing sources label"
pass OK