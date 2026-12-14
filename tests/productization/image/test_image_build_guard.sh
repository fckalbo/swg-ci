#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"

die() { printf 'test_image_build_guard: %s\n' "$*" >&2; exit 1; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

IMAGE_MARKER=/etc/amastan/image-build-in-progress
DISPOSABLE_MARKER=/etc/amastan/disposable-vm-test
export AMASTAN_IMAGE_BUILD_HOSTNAME_ACTUAL=amastan

# shellcheck source=scripts/productization/lib-disposable-vm-guard.sh
source "$REPO_ROOT/scripts/productization/lib-disposable-vm-guard.sh"

if amastan_image_build_active; then
  die "image build must be inactive without marker and AMASTAN_IMAGE_BUILD"
fi

export AMASTAN_IMAGE_BUILD=1
if amastan_image_build_active; then
  die "image build must be inactive without marker file"
fi

if [[ $EUID -eq 0 ]]; then
  mkdir -p "$(dirname "$IMAGE_MARKER")"
  printf 'build-9\n' >"$IMAGE_MARKER"
  chmod 0600 "$IMAGE_MARKER"
  amastan_image_build_active || die "image build should be active with root-owned marker"

  mkdir -p "$(dirname "$DISPOSABLE_MARKER")"
  touch "$DISPOSABLE_MARKER"
  chmod 0644 "$DISPOSABLE_MARKER"
  if amastan_image_build_active; then
    die "image build must refuse when disposable-vm-test is present"
  fi
  rm -f "$DISPOSABLE_MARKER"
  rm -f "$IMAGE_MARKER"
else
  printf 'test_image_build_guard: SKIP root-owned marker active case (not root; production marker stays under /etc/amastan)\n'
  nonroot_marker="$TMP/nonroot-marker"
  printf 'build-9\n' >"$nonroot_marker"
  chmod 0600 "$nonroot_marker"
  if amastan_image_build_marker_valid_at "$nonroot_marker"; then
    die "non-root-owned marker must fail marker_valid (uid check)"
  fi
fi

export AMASTAN_IMAGE_BUILD=0
if amastan_image_build_active; then
  die "image build must be inactive when AMASTAN_IMAGE_BUILD=0"
fi

out=$(amastan_productization_preflight_destructive "" 0 2>&1) || true
if [[ "$out" != *'refusing: pass'* && "$out" != *'run as root'* ]]; then
  printf '%s\n' "$out" >&2
  die "preflight_destructive must refuse without image-build or disposable-vm"
fi

printf 'test_image_build_guard: OK\n'