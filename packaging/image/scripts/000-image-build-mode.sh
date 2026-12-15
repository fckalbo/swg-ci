#!/usr/bin/env bash
# Establish G2 Packer image-build context (marker file for productization guards).
set -euo pipefail

# shellcheck source=/var/lib/amastan-build/lib-provision.sh
source /var/lib/amastan-build/lib-provision.sh

amastan_provision_begin

[[ ${AMASTAN_IMAGE_BUILD:-0} == 1 ]] || die "AMASTAN_IMAGE_BUILD=1 required"
BUILD_ID=${AMASTAN_IMAGE_BUILD_ID:-unknown}
install -d -m 0755 /etc/amastan
printf '%s\n' "$BUILD_ID" > /etc/amastan/image-build-in-progress
chmod 0600 /etc/amastan/image-build-in-progress
[[ "$(hostname)" == amastan ]] || die "unexpected hostname for image build (want amastan)"

amastan_provision_end