#!/usr/bin/env bash
# Extract git archive to /opt/amastan (never rsync from lab).
set -euo pipefail

# shellcheck disable=SC2034  # read by lib-provision.sh after source
AMASTAN_PROVISION_SCRIPT=02-stage-appliance-tag.sh
# shellcheck source=/var/lib/amastan-build/lib-provision.sh
source /var/lib/amastan-build/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

REPO=/opt/amastan
ARCHIVE=${AMASTAN_SOURCE_ARCHIVE:-/var/lib/amastan-build/amastan-source.tar.zst}
TMP_EXTRACT=/var/lib/amastan-build/amastan-extract

die() { echo "02-stage-appliance-tag: $*" >&2; exit 1; }

[[ -r $ARCHIVE ]] || die "source archive missing: $ARCHIVE"

rm -rf "$TMP_EXTRACT"
mkdir -p "$TMP_EXTRACT" "$REPO"
if [[ "$ARCHIVE" == *.zst ]]; then
  zstd -d -c "$ARCHIVE" | tar -xf - -C "$TMP_EXTRACT"
else
  tar -xf "$ARCHIVE" -C "$TMP_EXTRACT"
fi

rsync -a --delete "$TMP_EXTRACT"/ "$REPO"/
rm -rf "$TMP_EXTRACT"

# Customer images ship no in-tree docs bundle (docs ship separately).
rm -rf "$REPO/docs" "$REPO/website" 2>/dev/null || true

# S1 seal: keyring kid only — never ship vendor_ed25519.pub at repo root in the image.
KEYRING="$REPO/config/license/keyring"
mkdir -p "$KEYRING"
if [[ -f "$KEYRING/amastan-2026-1.pub" ]]; then
  :
elif [[ -f "$REPO/config/license/vendor_ed25519.pub" ]]; then
  install -m 0644 "$REPO/config/license/vendor_ed25519.pub" "$KEYRING/amastan-2026-1.pub"
fi
rm -f "$REPO/config/license/vendor_ed25519.pub" "$REPO/config/license/vendor_ed25519.pem" 2>/dev/null || true
# W8 LICENCE KID (CTO ruling): a Community image keeps only the founder's licence key (kid amastan-2026-2)
# in its keyring; Lite and editionless images keep the keyring as staged (FINDING LITE-OLD-KID).
IMAGE_EDITION=""
if [[ -f /var/lib/amastan-build/amastan-payload/edition ]]; then
  IMAGE_EDITION=$(tr -d '[:space:]' </var/lib/amastan-build/amastan-payload/edition)
fi
# shellcheck source=scripts/productization/image/lib-licence-keyring.sh
source "$REPO/scripts/productization/image/lib-licence-keyring.sh"
amastan_stage_licence_keyring "$KEYRING" "$IMAGE_EDITION" "${AMASTAN_IMAGE_DEV:-false}" ||
  die "licence keyring refused (see above)"

[[ ! -e $REPO/.git ]] || die ".git must not ship in /opt/amastan"
[[ ! -f $REPO/.env ]] || die ".env must not ship — only .env.example"
[[ -f $REPO/.env.example ]] || echo "02-stage-appliance-tag: warn: .env.example missing"

# F1 branding + G1 enrol scripts under /opt/amastan. The boot-menu password hash
# (F-074) comes from build-qcow2.sh --grub-pbkdf2-file via the payload; a release
# image without it is refused, a development image boots with an open menu (warning).
GRUB_HASH_FILE=/var/lib/amastan-build/amastan-payload/grub-pbkdf2
BRANDING_ARGS=()
if [[ -s $GRUB_HASH_FILE ]]; then
  BRANDING_ARGS=(--grub-pbkdf2-file "$GRUB_HASH_FILE")
elif [[ ${AMASTAN_IMAGE_DEV:-false} == true || ${AMASTAN_IMAGE_DEV:-false} == 1 ]]; then
  echo "02-stage-appliance-tag: WARNING: no boot-menu password hash in the payload (development image)"
else
  die "boot-menu password hash missing from the payload ($GRUB_HASH_FILE): build-qcow2.sh --grub-pbkdf2-file"
fi
[[ -x $REPO/scripts/productization/install-host-branding.sh ]] \
  || die "scripts/productization/install-host-branding.sh not shipped"
"$REPO/scripts/productization/install-host-branding.sh" "${BRANDING_ARGS[@]}"
rm -f "$GRUB_HASH_FILE"

# shellcheck source=/dev/null
source "$REPO/scripts/productization/lib-install-disk-encryption-tree.sh"
install_disk_encryption_tree "$REPO"

install -m 0644 "$REPO/packaging/host/systemd/amastan-luks-reencrypt-resume.service" \
  /etc/systemd/system/amastan-luks-reencrypt-resume.service
systemctl daemon-reload

[[ ! -e $REPO/config/license/vendor_ed25519.pem ]] || die "vendor private key in tree"

if [[ ! -f /etc/initramfs-tools/hooks/clevis-premount && -f $REPO/packaging/host/initramfs/clevis-premount ]]; then
  install -m 0755 "$REPO/packaging/host/initramfs/clevis-premount" \
    /etc/initramfs-tools/hooks/clevis-premount
  update-initramfs -u -k all
fi

echo "02-stage-appliance-tag: OK"