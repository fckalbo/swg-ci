#!/usr/bin/env bash
# W4-OS: install OS hardening (unattended security upgrades, sysctl, sshd,
# Amastan hardening baseline + package gates). Free Ubuntu 24.04 LTS only — no Ubuntu Pro.
# Runs after 01-install-amastan-host.sh.
set -euo pipefail

# Exported for lib-provision.sh die/begin/end banners (sourced below).
export AMASTAN_PROVISION_SCRIPT=04-harden-os.sh
# Packer uploads lib-provision.sh to /tmp; in-tree path used when shellcheck -x.
# shellcheck source=packaging/image/scripts/lib-provision.sh
# shellcheck disable=SC1091  # /tmp path is Packer upload; real file via source= above
source /var/lib/amastan-build/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

REPO_OPT=/opt/amastan
FILES_DIR=$REPO_OPT/packaging/image/files
SCRIPTS_DIR=$REPO_OPT/packaging/image/scripts

die() { echo "04-harden-os: $*" >&2; exit 1; }

[[ -d $FILES_DIR ]] || die "missing $FILES_DIR"
[[ -d $SCRIPTS_DIR ]] || die "missing $SCRIPTS_DIR"

export DEBIAN_FRONTEND=noninteractive

# Security-pocket unattended upgrades (never auto-reboot; holds applied below).
amastan_apt_get update -qq
amastan_apt_get install -y -qq unattended-upgrades

# Free 24.04 only: must not ship Ubuntu Pro / ESM clients (purge if a mirror pulled them).
for pkg in ubuntu-advantage-tools ubuntu-pro-client ubuntu-pro-client-l10n; do
  if dpkg -s "$pkg" >/dev/null 2>&1; then
    amastan_apt_get purge -y -qq "$pkg" || die "failed to purge $pkg (must not remain)"
  fi
done

# Drop build-only toolchains if a provisioner pulled them in.
for pkg in build-essential gcc g++ make dpkg-dev; do
  if dpkg -s "$pkg" >/dev/null 2>&1; then
    amastan_apt_get purge -y -qq "$pkg" || true
  fi
done
# Purge every installed package the forbidden list matches (same list and matcher as the gate below),
# e.g. telnet, landscape-common, linux-headers-* pulled in by the base install. Fail closed.
amastan_forbidden_out=$("$SCRIPTS_DIR/check-package-set.sh" --rootfs / --print-hits) \
  || die "could not list forbidden packages (fail closed)"
AMASTAN_FORBIDDEN_HITS=()
if [[ -n $amastan_forbidden_out ]]; then
  mapfile -t AMASTAN_FORBIDDEN_HITS <<<"$amastan_forbidden_out"
fi
if [[ ${#AMASTAN_FORBIDDEN_HITS[@]} -gt 0 ]]; then
  amastan_apt_get purge -y -qq "${AMASTAN_FORBIDDEN_HITS[@]}" \
    || die "failed to purge forbidden packages: ${AMASTAN_FORBIDDEN_HITS[*]}"
fi
amastan_apt_get autoremove -y -qq || true

install -d -m 0755 /etc/apt/apt.conf.d /etc/apt/preferences.d /etc/sysctl.d /etc/ssh/sshd_config.d
install -d -m 0755 /etc/systemd/system/apt-daily.service.d \
  /etc/systemd/system/apt-daily-upgrade.service.d

install -m 0644 "$FILES_DIR/apt-conf.d-20auto-upgrades" /etc/apt/apt.conf.d/20auto-upgrades
install -m 0644 "$FILES_DIR/apt-conf.d-50unattended-upgrades" /etc/apt/apt.conf.d/50unattended-upgrades
install -m 0644 "$FILES_DIR/apt-preferences.d-amastan-holds" /etc/apt/preferences.d/amastan-holds
install -m 0644 "$FILES_DIR/sysctl.d-99-amastan-hardening.conf" /etc/sysctl.d/99-amastan-hardening.conf
# Lexical order: 40 hardening, then 50 breakglass (installed by 01-install-amastan-host.sh).
install -m 0644 "$FILES_DIR/sshd_config.d-amastan-hardening.conf" \
  /etc/ssh/sshd_config.d/40-amastan-hardening.conf
# The installer's build-time drop-in (PasswordAuthentication yes for the packer build user) must not ship.
# 40-amastan-hardening.conf already wins for sshd (first value read is used), so removing it changes
# nothing for the running build; the image then carries no "yes" at all (gate 5.1.2 below).
rm -f /etc/ssh/sshd_config.d/50-cloud-init.conf
if grep -qsE '^[[:space:]]*(PasswordAuthentication|KbdInteractiveAuthentication)[[:space:]]+yes' /etc/ssh/sshd_config.d/*.conf; then
  die "an sshd drop-in still enables password/keyboard-interactive login"
fi
install -m 0644 "$FILES_DIR/systemd-apt-daily.service.d-amastan-timeout.conf" \
  /etc/systemd/system/apt-daily.service.d/amastan-timeout.conf
install -m 0644 "$FILES_DIR/systemd-apt-daily-upgrade.service.d-amastan-timeout.conf" \
  /etc/systemd/system/apt-daily-upgrade.service.d/amastan-timeout.conf
# W6F-LABA-ALERTS (LABA-16): explicit cap and free-space floor for the system journal on /var/log.
install -d -m 0755 /etc/systemd/journald.conf.d
install -m 0644 "$FILES_DIR/journald.conf.d-90-amastan-log-cap.conf" \
  /etc/systemd/journald.conf.d/90-amastan-log-cap.conf

# Apply sysctl now so the build VM matches the shipped baseline (best-effort in chroot-less build).
if command -v sysctl >/dev/null 2>&1; then
  sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-amastan-hardening.conf >/dev/null 2>&1 || true
fi

# Enable the unattended-upgrades timer/service; apt-daily stays vendor-enabled with our timeout.
systemctl enable unattended-upgrades.service 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true

# Ship the committed intentional package set onto the image for operators.
install -d -m 0755 /etc/amastan
if [[ -f $REPO_OPT/packaging/image/package-set.txt ]]; then
  install -m 0644 "$REPO_OPT/packaging/image/package-set.txt" /etc/amastan/package-set.txt
else
  die "missing $REPO_OPT/packaging/image/package-set.txt"
fi

# Build gates: forbidden packages + Amastan hardening baseline (CIS-aligned subset).
PKG_CHECK=$SCRIPTS_DIR/check-package-set.sh
CIS_CHECK=$SCRIPTS_DIR/check-cis-l1.sh
[[ -x $PKG_CHECK ]] || die "missing $PKG_CHECK"
[[ -x $CIS_CHECK ]] || die "missing $CIS_CHECK"

"$PKG_CHECK" --rootfs / || die "package-set check failed on live image"
"$CIS_CHECK" --rootfs / --exceptions "$REPO_OPT/packaging/image/cis-exceptions.txt" \
  || die "Amastan hardening baseline check failed on live image"

echo "04-harden-os: OK"
