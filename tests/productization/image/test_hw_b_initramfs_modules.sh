#!/usr/bin/env bash
# W4-HW-b: initramfs carries virtio, vmw_pvscsi, hv_storvsc, nvme, megaraid_sas,
# smartpqi, ahci. Boot-test script covers QEMU-emulable controllers.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_hw_b_initramfs_modules
MODS="$REPO_ROOT/packaging/image/files/initramfs-tools-modules-amastan-storage"
PLATFORM="$REPO_ROOT/packaging/image/scripts/05-platform-support.sh"
INSTALL="$REPO_ROOT/packaging/image/scripts/01-install-amastan-host.sh"
BOOT_TEST="$REPO_ROOT/scripts/productization/image/boot-test-storage-controllers.sh"

die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -f $MODS ]] || die "missing $MODS"

required=(
  virtio_blk
  virtio_scsi
  virtio_pci
  vmw_pvscsi
  hv_storvsc
  nvme
  megaraid_sas
  smartpqi
  ahci
)
for m in "${required[@]}"; do
  grep -qx "$m" "$MODS" || grep -qE "^${m}([[:space:]]|$)" "$MODS" \
    || die "initramfs modules list missing $m"
done
pass "storage controller modules listed"

prov=""
if [[ -f $PLATFORM ]]; then
  prov=$PLATFORM
elif grep -q 'initramfs-tools-modules-amastan-storage' "$INSTALL"; then
  prov=$INSTALL
else
  die "provision script must install initramfs-tools-modules-amastan-storage"
fi
grep -q 'initramfs-tools-modules-amastan-storage' "$prov" \
  || die "$prov must reference initramfs-tools-modules-amastan-storage"
grep -qE 'update-initramfs|/etc/initramfs-tools/modules' "$prov" \
  || die "$prov must merge modules into initramfs-tools and rebuild"
pass "provision merges modules into initramfs"

[[ -x $BOOT_TEST ]] || die "missing executable $BOOT_TEST"
# Script must name the QEMU-emulable controllers we can actually boot-test.
for kind in virtio nvme ahci; do
  grep -qi "$kind" "$BOOT_TEST" || die "boot-test script must cover $kind"
done
# And document the ones QEMU cannot faithfully emulate here.
for kind in vmw_pvscsi hv_storvsc megaraid_sas smartpqi; do
  grep -qi "$kind" "$BOOT_TEST" || die "boot-test script must mention $kind (even if host-only)"
done
pass "boot-test script covers QEMU-emulable + documents the rest"

# Dry-run / --list mode must work without KVM (unit gate).
list_out=$("$BOOT_TEST" --list) || die "boot-test --list failed"
printf '%s\n' "$list_out" | grep -qi virtio || die "--list must include virtio"
printf '%s\n' "$list_out" | grep -qi nvme || die "--list must include nvme"
printf '%s\n' "$list_out" | grep -qi ahci || die "--list must include ahci"
pass "boot-test --list works offline"

printf '%s: OK\n' "$ME"
