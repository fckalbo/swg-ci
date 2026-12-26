#!/usr/bin/env bash
# Licence keyring for the image (CTO ruling LICENCE KID). Sourced by 02-stage-appliance-tag.sh from the
# staged tree (/opt/amastan/scripts/productization/image/), and by tests/productization/image/test_stage_licence_keyring.sh.
#
# A Community image trusts one licence key: the founder's, kid amastan-2026-2
# (config/license/keyring/amastan-2026-2.pub). Every other entry leaves its keyring, so the sidecar's
# kid lookup (sidecar/app/licensing/verify.py) can reach no other key; compose/packs/community-pack.yml
# points the fallback path at the same file. A Community release image without that key is refused; a
# development image keeps its keyring as staged, with a WARNING.
# Lite and editionless images keep the keyring as staged (Lite frozen; FINDING LITE-OLD-KID).

AMASTAN_FOUNDER_LICENCE_KID=amastan-2026-2

# amastan_stage_licence_keyring KEYRING_DIR EDITION DEV
#   EDITION: lite | community | "" (editionless). DEV: true or 1 for a development image.
amastan_stage_licence_keyring() {
  local keyring=${1:?keyring directory} edition=${2-} dev=${3-} key entry
  key="$AMASTAN_FOUNDER_LICENCE_KID.pub"
  [[ $edition == community ]] || return 0
  if [[ ! -f $keyring/$key || -L $keyring/$key ]]; then
    if [[ $dev == true || $dev == 1 ]]; then
      echo "lib-licence-keyring: WARNING: no $key in the keyring: licences signed by the founder's key cannot verify on this image (development build)" >&2
      return 0
    fi
    echo "lib-licence-keyring: Community images need config/license/keyring/$key (the founder's licence public key)" >&2
    return 1
  fi
  for entry in "$keyring"/* "$keyring"/.[!.]* "$keyring"/..?*; do
    [[ -e $entry || -L $entry ]] || continue
    [[ $entry == "$keyring/$key" ]] && continue
    rm -rf -- "$entry"
  done
  echo "lib-licence-keyring: Community keyring holds only $key"
}
