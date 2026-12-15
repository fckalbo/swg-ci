#!/usr/bin/env bash
# W4-HW-b: guest tools (hypervisor-gated), boot storage drivers, cloud-init
# datasource pin (NoCloud/None). Runs BEFORE 04-harden-os.sh: its linux-* apt holds (Pin-Priority -1)
# would block the Hyper-V tools, and its forbidden-package gate must see what this installs.
set -euo pipefail

export AMASTAN_PROVISION_SCRIPT=05-platform-support.sh
# shellcheck source=packaging/image/scripts/lib-provision.sh
# shellcheck disable=SC1091
source /var/lib/amastan-build/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

REPO_OPT=/opt/amastan
FILES_DIR=$REPO_OPT/packaging/image/files

die() { echo "05-platform-support: $*" >&2; exit 1; }

[[ -d $FILES_DIR ]] || die "missing $FILES_DIR"

export DEBIAN_FRONTEND=noninteractive

# Guest tools: each family's units are gated by systemd ConditionVirtualization
# drop-ins below so they stay inert on the wrong hypervisor.
amastan_apt_get update -qq
# Ubuntu ships the Hyper-V daemons (hv-kvp/vss/fcopy-daemon.service) in linux-cloud-tools-common, with the
# binaries in the package for the running kernel ("hyperv-daemons" is the Fedora/RHEL name: not in Ubuntu).
KVER=$(uname -r)
amastan_apt_get install -y -qq qemu-guest-agent open-vm-tools linux-cloud-tools-common "linux-cloud-tools-$KVER"
for p in qemu-guest-agent open-vm-tools linux-cloud-tools-common "linux-cloud-tools-$KVER"; do
  [[ $(dpkg-query -W -f='${Status}' "$p" 2>/dev/null) == "install ok installed" ]] || die "$p not installed"
done
for d in hv_kvp_daemon hv_vss_daemon hv_fcopy_daemon; do
  dpkg -L "linux-cloud-tools-$KVER" "linux-cloud-tools-common" | grep -q "/$d\$" || die "$d missing for kernel $KVER"
done
for u in qemu-guest-agent open-vm-tools vgauth hv-fcopy-daemon hv-kvp-daemon hv-vss-daemon; do
  systemctl cat "$u.service" >/dev/null 2>&1 || die "unit $u.service not installed"
done

# Explicit destination paths (tests + operators grep these names).
install -d -m 0755 \
  /etc/systemd/system/qemu-guest-agent.service.d \
  /etc/systemd/system/open-vm-tools.service.d \
  /etc/systemd/system/vgauth.service.d \
  /etc/systemd/system/hv-fcopy-daemon.service.d \
  /etc/systemd/system/hv-kvp-daemon.service.d \
  /etc/systemd/system/hv-vss-daemon.service.d
install -m 0644 "$FILES_DIR/systemd/qemu-guest-agent.service.d/amastan-virt.conf" \
  /etc/systemd/system/qemu-guest-agent.service.d/amastan-virt.conf
install -m 0644 "$FILES_DIR/systemd/open-vm-tools.service.d/amastan-virt.conf" \
  /etc/systemd/system/open-vm-tools.service.d/amastan-virt.conf
install -m 0644 "$FILES_DIR/systemd/vgauth.service.d/amastan-virt.conf" \
  /etc/systemd/system/vgauth.service.d/amastan-virt.conf
install -m 0644 "$FILES_DIR/systemd/hv-fcopy-daemon.service.d/amastan-virt.conf" \
  /etc/systemd/system/hv-fcopy-daemon.service.d/amastan-virt.conf
install -m 0644 "$FILES_DIR/systemd/hv-kvp-daemon.service.d/amastan-virt.conf" \
  /etc/systemd/system/hv-kvp-daemon.service.d/amastan-virt.conf
install -m 0644 "$FILES_DIR/systemd/hv-vss-daemon.service.d/amastan-virt.conf" \
  /etc/systemd/system/hv-vss-daemon.service.d/amastan-virt.conf

# Enable the units; ConditionVirtualization keeps them from starting elsewhere.
systemctl enable qemu-guest-agent.service
systemctl enable open-vm-tools.service
systemctl enable hv-fcopy-daemon.service hv-kvp-daemon.service hv-vss-daemon.service

# Boot-time storage controllers for KVM, VMware, Hyper-V, NVMe, HPE/Dell RAID, AHCI.
MODS_SRC=$FILES_DIR/initramfs-tools-modules-amastan-storage
[[ -f $MODS_SRC ]] || die "missing $MODS_SRC"
install -d -m 0755 /etc/initramfs-tools
touch /etc/initramfs-tools/modules
chmod 0644 /etc/initramfs-tools/modules
while IFS= read -r mod || [[ -n $mod ]]; do
  [[ -z $mod || $mod == \#* ]] && continue
  if ! grep -qx "$mod" /etc/initramfs-tools/modules; then
    printf '%s\n' "$mod" >>/etc/initramfs-tools/modules
  fi
done <"$MODS_SRC"
# Keep a copy under /etc/amastan for operators.
install -d -m 0755 /etc/amastan
install -m 0644 "$MODS_SRC" /etc/amastan/initramfs-modules-storage.txt
update-initramfs -u -k all || die "update-initramfs failed after storage modules"

# cloud-init: pin datasources so first boot never probes VMware or Azure.
DS_SRC=$FILES_DIR/cloud.cfg.d-99-amastan-datasource.cfg
[[ -f $DS_SRC ]] || die "missing $DS_SRC"
install -d -m 0755 /etc/cloud/cloud.cfg.d
install -m 0644 "$DS_SRC" /etc/cloud/cloud.cfg.d/99-amastan-datasource.cfg

systemctl daemon-reload 2>/dev/null || true

echo "05-platform-support: OK"
