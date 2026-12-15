#!/usr/bin/env bash
# Install appliance-cli binaries built on the packer host (Go >= 1.23).
set -euo pipefail

# shellcheck disable=SC2034  # read by lib-provision.sh after source
AMASTAN_PROVISION_SCRIPT=015-build-amastan-cli.sh
# shellcheck source=/var/lib/amastan-build/lib-provision.sh
source /var/lib/amastan-build/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

PAYLOAD=/var/lib/amastan-build/amastan-payload
BIN="$PAYLOAD/bin"

die() { echo "015-build-amastan-cli: $*" >&2; exit 1; }

[[ -d $BIN ]] || die "missing host payload dir $BIN (packer must upload amastan-payload)"
[[ -x $BIN/amastan ]] || die "missing $BIN/amastan (build on host with build-qcow2 stage_payload)"
[[ -x $BIN/amastan-priv ]] || die "missing $BIN/amastan-priv"
[[ -x $BIN/amastan-agent ]] || die "missing $BIN/amastan-agent"

install -m 0755 "$BIN/amastan" /usr/local/bin/amastan
install -m 0755 "$BIN/amastan-priv" /usr/local/sbin/amastan-priv
install -m 0755 "$BIN/amastan-agent" /usr/local/sbin/amastan-agent
chown root:root /usr/local/bin/amastan /usr/local/sbin/amastan-priv /usr/local/sbin/amastan-agent
if [[ -x $BIN/amastan-breakglass ]]; then
  install -m 0755 "$BIN/amastan-breakglass" /usr/local/bin/amastan-breakglass
  chown root:root /usr/local/bin/amastan-breakglass
  # Support menu: login shell and ForceCommand of amastan-support (internal/support).
  [[ -x $BIN/amastan-support-menu ]] || die "missing $BIN/amastan-support-menu"
  install -m 0755 "$BIN/amastan-support-menu" /usr/local/bin/amastan-support-menu
  chown root:root /usr/local/bin/amastan-support-menu
fi

priv_path="$(amastan --print-priv-path 2>/dev/null || true)"
if [[ -z $priv_path ]] || [[ ! -x $priv_path ]]; then
  die "amastan --print-priv-path must name installed amastan-priv (got ${priv_path:-<empty>})"
fi
echo "015-build-amastan-cli: OK (priv=$priv_path)"