#!/usr/bin/env bash
# Production hosts must not honour AMASTAN_* path/build overrides without disposable marker (S1).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

export AMASTAN_DISPOSABLE_VM_MARKER=/tmp/evil-disposable-marker
export AMASTAN_LAB_APPLIANCE_MARKER=/tmp/evil-lab
export AMASTAN_IMAGE_BUILD_MARKER=/tmp/evil-image-build
export AMASTAN_IMAGE_BUILD_HOSTNAME=evil-host
export AMASTAN_IMAGE_BUILD=1
export AMASTAN_IMAGE_BUILD_HOSTNAME_ACTUAL=evil-host
export AMASTAN_INSTALL_ROOT=/tmp/evil-install-root

# shellcheck source=scripts/productization/amastan-test-env.sh
source "$REPO_ROOT/scripts/productization/amastan-test-env.sh"

prod=/etc/amastan/disposable-vm-test
[[ $DISPOSABLE_VM_MARKER == "$prod" ]] || {
  echo "FAIL: DISPOSABLE_VM_MARKER=$DISPOSABLE_VM_MARKER want $prod" >&2
  exit 1
}
[[ $IMAGE_BUILD_MARKER == /etc/amastan/image-build-in-progress ]] || {
  echo "FAIL: IMAGE_BUILD_MARKER=$IMAGE_BUILD_MARKER" >&2
  exit 1
}
amastan_image_build_active && {
  echo "FAIL: image build active without production marker" >&2
  exit 1
}
root=$(amastan_resolve_install_root)
[[ $root == /opt/amastan ]] || {
  echo "FAIL: install root=$root want /opt/amastan" >&2
  exit 1
}

printf 'OK: marker path env ignored without disposable marker\n'