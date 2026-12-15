#!/usr/bin/env bash
# ST-16 sweeps — remove build user, histories, cloud-init, SSH host keys.
set -euo pipefail

# shellcheck disable=SC2034  # read by lib-provision.sh after source
AMASTAN_PROVISION_SCRIPT=99-sanitize.sh
# shellcheck source=/var/lib/amastan-build/lib-provision.sh
source /var/lib/amastan-build/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

REPO=/opt/amastan
SCANNER=$REPO/scripts/productization/scan-image-secrets.sh

die() { echo "99-sanitize: $*" >&2; exit 1; }

# Build user from autoinstall
rm -f /etc/sudoers.d/packer-build /etc/sudoers.d/packer 2>/dev/null || true
rm -f /etc/amastan/image-build-in-progress /etc/amastan/disposable-vm-test 2>/dev/null || true
rm -rf /run/amastan-bootstrap.key 2>/dev/null || true
# packer user + /home/packer: removed in packer shutdown_command (cannot userdel while SSH session is packer).
if id swg >/dev/null 2>&1; then
  die "swg user must not exist on customer image"
fi

rm -f /root/.bash_history /home/*/.bash_history 2>/dev/null || true
history -c 2>/dev/null || true

rm -rf /var/lib/cloud/instances /var/lib/cloud/instance 2>/dev/null || true
rm -f /etc/cloud/cloud.cfg.d/99-installer.cfg 2>/dev/null || true

rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub 2>/dev/null || true
dpkg-reconfigure -f noninteractive openssh-server 2>/dev/null || true
# Regenerate on first customer boot — leave keys absent for scan gate.
rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub 2>/dev/null || true

: > /etc/machine-id
chmod 0444 /etc/machine-id

rm -f "$REPO/.env" "$REPO/config/jwt/private.pem" 2>/dev/null || true
rm -rf "$REPO/.git" 2>/dev/null || true

find "$REPO" -type f -name '.env' ! -name '.env.example' -delete 2>/dev/null || true

# Build staging (payload with the built-in licence token, image bundles, source archive) lives in
# /var/lib/amastan-build because the customer layout mounts /tmp small and noexec (W4-HW-d).
# It must be gone before the secret scan; a leftover fails the build.
BUILD_STAGE=/var/lib/amastan-build
rm -rf "$BUILD_STAGE" || die "failed to remove build staging $BUILD_STAGE"
[[ ! -e $BUILD_STAGE ]] || die "build staging $BUILD_STAGE still present"

ROOT_AK=/root/.ssh/authorized_keys
if [[ -f $ROOT_AK ]]; then
  lines=$(wc -l <"$ROOT_AK" | tr -d ' ')
  sum_prefix=$(sha256sum "$ROOT_AK" | awk '{print substr($1, 1, 16)}')
  first_field=$(awk 'NR==1 { print $1; exit }' "$ROOT_AK" 2>/dev/null || true)
  [[ -n $first_field ]] || first_field=empty
  echo "99-sanitize: removing $ROOT_AK (lines=$lines sha256_prefix=$sum_prefix first_field=$first_field)"
  rm -f "$ROOT_AK"
fi

# Drop Packer/installer journals BEFORE the scan (the scanner rejects any persistent journal).
# journald keeps running but moves to volatile /run storage, so the rest of the build
# (scan, shutdown_command's userdel) never writes to /var/log/journal again.
# On the customer's first boot journald finds /var/log/journal and persists as usual.
if systemctl is-active --quiet systemd-journald 2>/dev/null; then
  journalctl --relinquish-var || die "journalctl --relinquish-var failed"
fi
if [[ -d /var/log/journal ]]; then
  find /var/log/journal -mindepth 1 -delete || die "failed to purge /var/log/journal"
fi
rm -rf /var/log/installer 2>/dev/null || true
while IFS= read -r -d '' logf; do
  if grep -qi packer "$logf" 2>/dev/null; then
    rm -f "$logf"
  fi
done < <(find /var/log -maxdepth 1 -type f -name '*.log' -print0 2>/dev/null)

# No login prompt on the serial console of a customer image (there is no account to use
# there; tty1 runs the Amastan wizard/console). Kernel boot messages still go to ttyS0.
ln -sf /dev/null /etc/systemd/system/serial-getty@ttyS0.service

if [[ -x $SCANNER ]]; then
  ROOT=/ SCAN_LIVE_BUILD_USER=packer bash -c "cd / && $SCANNER /" || die "scan-image-secrets failed on live image"
else
  echo "99-sanitize: warn: scanner missing at $SCANNER"
fi

echo "99-sanitize: OK"