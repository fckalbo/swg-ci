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

# The HA deploy must build and stamp BOTH envoy-a and envoy-b (restores the 'build envoy-a envoy-b'
# check dropped in 20598e05). Take the arguments of the deploy's live call and run the real lib with
# them against a fake docker: envoy-a carries the current label, envoy-b a stale one.
HA="$REPO_ROOT/scripts/appliance/deploy-lab-appliance-ha.sh"
mapfile -t calls < <(grep -E '^[[:space:]]*amastan_ensure_envoy_images[[:space:]]' "$HA" || true)
((${#calls[@]} == 1)) || die "deploy-lab: want exactly one amastan_ensure_envoy_images call, got ${#calls[@]}"
read -r -a argv <<<"${calls[0]%%[[:space:]]#*}"
project="${argv[2]:-}"
services=("${argv[@]:3}")
[[ -n $project ]] || die "deploy-lab amastan_ensure_envoy_images has no project: ${calls[0]}"
[[ " ${services[*]} " == *" envoy-a "* ]] || die "deploy-lab amastan_ensure_envoy_images does not name envoy-a: ${calls[0]}"
[[ " ${services[*]} " == *" envoy-b "* ]] || die "deploy-lab amastan_ensure_envoy_images does not name envoy-b: ${calls[0]}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/root/scripts/runtime"
cp "$REPO_ROOT/Dockerfile.envoy" "$tmp/root/Dockerfile.envoy"
cp "$REPO_ROOT/scripts/runtime/envoy-entrypoint.sh" "$tmp/root/scripts/runtime/envoy-entrypoint.sh"
cat >"$tmp/bin/docker" <<'FAKE'
#!/bin/sh
echo "$*" >>"$DOCKER_LOG"
if [ "$1" = image ] && [ "$2" = inspect ]; then
  case "$*" in
    *-envoy-a) printf '%s\n' "$WANT_SHA" ;;
    *-envoy-b) printf '%s\n' stale-sources-sha ;;
    *) exit 1 ;;
  esac
fi
exit 0
FAKE
chmod +x "$tmp/bin/docker"
# shellcheck source=/dev/null
source "$REPO_ROOT/scripts/appliance/lib-envoy-image-build.sh"
WANT_SHA="$(amastan_envoy_sources_sha "$tmp/root")"
[[ -n $WANT_SHA ]] || die "empty sources sha"
export WANT_SHA

run_ensure() { # LOG SERVICES...: the real amastan_ensure_envoy_images with the fake docker first on PATH
  local log=$1
  shift
  (export PATH="$tmp/bin:$PATH" DOCKER_LOG="$log"; amastan_ensure_envoy_images "$tmp/root" "$project" "$@" >/dev/null)
}

run_ensure "$tmp/ha.log" "${services[@]}"
grep -qE "^build --build-arg ENVOY_SOURCES_SHA=${WANT_SHA} .* -t ${project}-envoy-a " "$tmp/ha.log" \
  || die "HA deploy arguments: a stale ${project}-envoy-b did not rebuild ${project}-envoy-a with the sources label"
grep -qx "tag ${project}-envoy-a ${project}-envoy-b" "$tmp/ha.log" \
  || die "HA deploy arguments: ${project}-envoy-b was not tagged from the rebuilt envoy-a image"
[[ "$(cat "$tmp/root/config/dynamic/envoy-image.stamp")" == "$WANT_SHA" ]] \
  || die "HA deploy arguments: envoy-image.stamp does not hold the sources sha"

# Control: the fake tells the two apart. A call naming envoy-a alone leaves the stale envoy-b as it is.
run_ensure "$tmp/a-only.log" envoy-a
if grep -qE '^(build|tag) ' "$tmp/a-only.log"; then
  die "control: envoy-a alone (fresh label) must not build or tag; the envoy-b check above would prove nothing"
fi
pass OK
