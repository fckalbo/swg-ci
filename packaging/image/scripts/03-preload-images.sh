#!/usr/bin/env bash
# Load docker save bundles staged beside the packer build (from export-images.sh).
set -euo pipefail

# shellcheck disable=SC2034  # read by lib-provision.sh after source
AMASTAN_PROVISION_SCRIPT=03-preload-images.sh
# shellcheck source=/tmp/lib-provision.sh
source /tmp/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

amastan_ensure_docker_running

BUNDLE_DIR=${AMASTAN_IMAGE_BUNDLE_DIR:-/tmp/amastan-images}
MANIFEST="$BUNDLE_DIR/manifest.json"
LIB_VERIFY="/tmp/lib-verify-preloaded-images.sh"
if [[ -f /opt/amastan/scripts/release/lib-verify-preloaded-images.sh ]]; then
  LIB_VERIFY="/opt/amastan/scripts/release/lib-verify-preloaded-images.sh"
elif [[ -f "$BUNDLE_DIR/../lib-verify-preloaded-images.sh" ]]; then
  LIB_VERIFY="$BUNDLE_DIR/../lib-verify-preloaded-images.sh"
fi

die() { echo "03-preload-images: $*" >&2; exit 1; }

image_build_is_dev() {
  [[ "${AMASTAN_IMAGE_DEV:-false}" == "true" || "${AMASTAN_IMAGE_DEV:-false}" == "1" ]]
}

if [[ ! -d $BUNDLE_DIR ]]; then
  if image_build_is_dev; then
    echo "03-preload-images: no bundle dir ($BUNDLE_DIR) — skip preload (dev build)"
    exit 0
  fi
  die "release build missing image bundle dir $BUNDLE_DIR (host must upload /tmp/amastan-images)"
fi

shopt -s nullglob
bundles=("$BUNDLE_DIR"/*.tar.zst)
if [[ ${#bundles[@]} -eq 0 ]]; then
  if image_build_is_dev; then
    echo "03-preload-images: no bundles — skip preload (dev build)"
    exit 0
  fi
  if [[ -f $MANIFEST ]]; then
    die "manifest present but no *.tar.zst — run scripts/release/export-images.sh on build host"
  fi
  die "release build requires image bundles under $BUNDLE_DIR (export-images.sh + packer upload)"
fi

declare -A loaded_bundle=()
for zst in "${bundles[@]}"; do
  base=${zst##*/}
  [[ -n ${loaded_bundle[$base]+x} ]] && continue
  loaded_bundle[$base]=1
  echo "03-preload-images: load $base"
  zstd -d -c "$zst" | docker load
done
shopt -u nullglob

if [[ -f $MANIFEST ]]; then
  install -d -m 0755 /var/lib/amastan
  install -m 0644 "$MANIFEST" /var/lib/amastan/preloaded-images-manifest.json
  WRITE_REL=/opt/amastan/scripts/release/write-release-env-from-manifest.sh
  [[ -x $WRITE_REL ]] || die "missing $WRITE_REL (image build cannot record AMASTAN_PRODUCT_IMAGE_TAG)"
  bash "$WRITE_REL" "$MANIFEST" /etc/amastan/release.env
  if [[ -f $LIB_VERIFY ]] && [[ -r $LIB_VERIFY ]]; then
    # shellcheck source=/dev/null
    source "$LIB_VERIFY"
    amastan_verify_manifest_bundle_files "$MANIFEST" "$BUNDLE_DIR" || \
      die "manifest references missing bundle file"
    if ! docker info -f '{{index .DriverStatus 0 1}}' 2>/dev/null | grep -q containerd.snapshotter; then
      die "docker engine must use containerd image store (features.containerd-snapshotter in /etc/docker/daemon.json)"
    fi
    amastan_finalize_preloaded_docker_images "$MANIFEST" || \
      die "docker missing image after load"
  fi
  install -d -m 0755 /var/lib/amastan/images
  {
    date -u +%Y-%m-%dT%H:%M:%SZ
    echo digests-verified
  } >/var/lib/amastan/images/.preload-done
  # Images are in the Docker store; drop build-host bundle archives (keep manifest + stamp).
  shopt -s nullglob
  for zst in "$BUNDLE_DIR"/*.tar.zst; do
    rm -f "$zst"
  done
  shopt -u nullglob
fi

echo "03-preload-images: OK"