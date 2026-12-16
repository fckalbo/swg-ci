#!/usr/bin/env bash
# Load docker save bundles staged beside the packer build (from export-images.sh).
set -euo pipefail

# shellcheck disable=SC2034  # read by lib-provision.sh after source
AMASTAN_PROVISION_SCRIPT=03-preload-images.sh
# shellcheck source=/var/lib/amastan-build/lib-provision.sh
source /var/lib/amastan-build/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

amastan_ensure_docker_running

BUNDLE_DIR=${AMASTAN_IMAGE_BUNDLE_DIR:-/var/lib/amastan-build/amastan-images}
MANIFEST="$BUNDLE_DIR/manifest.json"
LIB_VERIFY="/var/lib/amastan-build/lib-verify-preloaded-images.sh"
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
  die "release build missing image bundle dir $BUNDLE_DIR (host must upload /var/lib/amastan-build/amastan-images)"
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
  # W4-U: the installed release version (build-qcow2.sh --version / --release-version). The updater refuses
  # every bundle without it; release builds always stage one.
  REL_VER_FILE=/var/lib/amastan-build/amastan-payload/release-version
  REL_VER=""
  [[ -f $REL_VER_FILE ]] && REL_VER=$(tr -d '[:space:]' <"$REL_VER_FILE")
  if [[ -z $REL_VER && ${AMASTAN_IMAGE_DEV:-false} != true && ${AMASTAN_IMAGE_DEV:-false} != 1 ]]; then
    die "release version missing from the payload (build-qcow2.sh --version/--release-version)"
  fi
  AMASTAN_RELEASE_VERSION=$REL_VER bash "$WRITE_REL" "$MANIFEST" /etc/amastan/release.env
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

  # W4-HW-d / W4 exit layout gate. Docker 29 keeps images in the containerd store, which 00-install-docker.sh puts
  # on the Docker volume (it grows with the disk; /var is fixed). W4-U keeps one previous image set, so the Docker
  # volume must hold a second set of the size just loaded; / and /var keep 2G each. Build staging (removed by
  # 99-sanitize) counts as free on /var.
  GIB=$((1024 * 1024 * 1024))
  STORE=/var/lib/docker/containerd-store
  [[ ! -e /var/lib/containerd ]] || die "a containerd store exists on /var (/var/lib/containerd): images must be on the Docker volume"
  [[ $(stat -c %d "$STORE") == "$(stat -c %d /var/lib/docker)" ]] || die "$STORE is not on the Docker volume"
  [[ $(stat -c %d /var/lib/docker) != "$(stat -c %d /var)" ]] || die "/var/lib/docker is not its own volume"
  store_b=$(du -sxB1 "$STORE" | awk '{print $1}')
  stage_b=$(du -sxB1 /var/lib/amastan-build 2>/dev/null | awk '{print $1}')
  docker_free_b=$(df -B1 --output=avail /var/lib/docker | tail -1)
  var_free_b=$(( $(df -B1 --output=avail /var | tail -1) + ${stage_b:-0} ))
  root_free_b=$(df -B1 --output=avail / | tail -1)
  for m in / /var /var/log /var/lib/docker; do
    echo "03-preload-images: volume $(df -h --output=target,size,used,avail "$m" | tail -1 | tr -s ' ')"
  done
  echo "03-preload-images: image store $((store_b / 1024 / 1024))M on the Docker volume; Docker volume free $((docker_free_b / 1024 / 1024))M; /var free after build $((var_free_b / 1024 / 1024))M; / free $((root_free_b / 1024 / 1024))M"
  (( docker_free_b >= store_b + 2 * GIB )) || \
    die "the Docker volume cannot hold a second image set for update keep-previous (store $((store_b / 1024 / 1024))M, free $((docker_free_b / 1024 / 1024))M, need store + 2G)"
  (( var_free_b >= 2 * GIB )) || die "/var has only $((var_free_b / 1024 / 1024))M free after build (need 2G)"
  (( root_free_b >= 2 * GIB )) || die "/ has only $((root_free_b / 1024 / 1024))M free after build (need 2G)"
fi

echo "03-preload-images: OK"