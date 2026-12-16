#!/usr/bin/env bash
# Packer provisioner: install the SHA-256 pinned cosign that verifies signed offline updates (W4-U).
# appliance-cli update.BinCosign runs it at this fixed path; amastan-priv never looks it up on PATH.
# Download the pinned binary and check its SHA-256; never pipe a remote script into a shell.
set -euo pipefail

# shellcheck disable=SC2034  # read by lib-provision.sh after source
AMASTAN_PROVISION_SCRIPT=00c-install-cosign.sh
# shellcheck source=/var/lib/amastan-build/lib-provision.sh
source /var/lib/amastan-build/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

export DEBIAN_FRONTEND=noninteractive

# Must equal appliance-cli/internal/update/paths.go BinCosign.
INSTALL_PATH=/usr/local/bin/cosign
ASSET=cosign-linux-amd64

# The pin ships in the source tree, staged to /opt/amastan by 02-stage-appliance-tag.sh (Packer runs this
# script after it). Packer uploads this script alone, so there is no repo next to it to fall back on.
VERSIONS_FILE="/opt/amastan/packaging/image/cosign-versions.env"
[[ -f $VERSIONS_FILE ]] || die "missing $VERSIONS_FILE (02-stage-appliance-tag.sh must run first)"
# shellcheck disable=SC1090
source "$VERSIONS_FILE"
: "${AMASTAN_COSIGN_VERSION:?set in cosign-versions.env}"
: "${AMASTAN_COSIGN_URL:?set in cosign-versions.env}"
: "${AMASTAN_COSIGN_SHA256:?set in cosign-versions.env}"
[[ $AMASTAN_COSIGN_URL == https://github.com/sigstore/cosign/releases/download/* ]] \
  || die "cosign URL must be a sigstore/cosign GitHub release: $AMASTAN_COSIGN_URL"

WORKDIR="$(mktemp -d /var/lib/amastan-build/cosign.XXXXXX)"
trap 'rm -rf "$WORKDIR"; amastan_provision_end' EXIT

STAGE=""
if [[ -f /var/lib/amastan-build/amastan-payload/$ASSET ]]; then
  STAGE=/var/lib/amastan-build/amastan-payload/$ASSET
else
  amastan_apt_get install -y -qq ca-certificates curl
  STAGE="$WORKDIR/$ASSET"
  echo "00c-install-cosign: fetching pinned cosign $AMASTAN_COSIGN_VERSION"
  curl -fsSL --retry 3 --retry-delay 2 -o "$STAGE" "$AMASTAN_COSIGN_URL"
fi

got="$(sha256sum "$STAGE" | awk '{print $1}')"
if [[ $got != "$AMASTAN_COSIGN_SHA256" ]]; then
  echo "00c-install-cosign: SHA256 mismatch for $STAGE" >&2
  echo "  expected $AMASTAN_COSIGN_SHA256" >&2
  echo "  got      $got" >&2
  exit 1
fi

install -d -m 0755 -o root -g root "$(dirname "$INSTALL_PATH")"
install -m 0755 -o root -g root "$STAGE" "$INSTALL_PATH"

# The installed binary must report the pinned release.
ver="$("$INSTALL_PATH" version 2>&1 | awk '$1 == "GitVersion:" {print $2; exit}')"
[[ $ver == "$AMASTAN_COSIGN_VERSION" ]] || die "installed cosign reports '${ver:-nothing}', pin is $AMASTAN_COSIGN_VERSION"

echo "00c-install-cosign: OK version=$ver sha256=$got path=$INSTALL_PATH"
