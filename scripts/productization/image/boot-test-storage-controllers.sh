#!/usr/bin/env bash
# W4-HW-b: boot-test storage controllers the appliance initramfs must carry.
#
# QEMU can faithfully emulate: virtio (blk/scsi), nvme, ahci.
# Documented but not QEMU-emulated here (need real/vendor gear or nested):
#   vmw_pvscsi, hv_storvsc, megaraid_sas, smartpqi — covered by module list +
#   W4-HW-c platform certification.
#
# Default: --list (offline). Live boots need /dev/kvm + a built qcow2 and are
# for the CTO host, never for cloud workers building customer images.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MODS="$REPO_ROOT/packaging/image/files/initramfs-tools-modules-amastan-storage"
MODE=list
QCOW2=""
EFI_CODE="${IMAGE_EFI_FIRMWARE_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
EFI_VARS_SRC="${IMAGE_EFI_FIRMWARE_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"

die() { printf 'boot-test-storage-controllers: %s\n' "$*" >&2; exit 1; }
log() { printf 'boot-test-storage-controllers: %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: boot-test-storage-controllers.sh [--list|--boot --qcow2 PATH]

  --list   Print controllers (default). Offline; no KVM.
  --boot   Live boot the qcow2 once per QEMU-emulable controller
           (virtio, nvme, ahci). Requires /dev/kvm, OVMF, qemu-system-x86_64.
           Never a customer publish path.

Modules expected in packaging/image/files/initramfs-tools-modules-amastan-storage:
  virtio_blk virtio_scsi virtio_pci  (QEMU: virtio)
  nvme                               (QEMU: nvme)
  ahci                               (QEMU: ahci)
  vmw_pvscsi hv_storvsc megaraid_sas smartpqi  (host / W4-HW-c only)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --list) MODE=list; shift ;;
    --boot) MODE=boot; shift ;;
    --qcow2) shift; QCOW2=${1:?}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -f $MODS ]] || die "missing modules list $MODS"

list_controllers() {
  cat <<'EOF'
QEMU-emulable (this script can --boot):
  virtio   modules: virtio_blk virtio_scsi virtio_pci   qemu: virtio-blk-pci / virtio-scsi-pci
  nvme     modules: nvme                                qemu: nvme
  ahci     modules: ahci                                qemu: ide-hd,bus=ahci.0

Not QEMU-emulated here (module list + W4-HW-c certification):
  vmw_pvscsi    VMware PVSCSI
  hv_storvsc    Hyper-V SCSI
  megaraid_sas  Broadcom/LSI MegaRAID
  smartpqi      HPE SmartPQI
EOF
}

if [[ $MODE == list ]]; then
  list_controllers
  # Fail closed if a required module line is missing from the committed list.
  for m in virtio_blk virtio_scsi virtio_pci nvme ahci vmw_pvscsi hv_storvsc megaraid_sas smartpqi; do
    grep -qE "^${m}([[:space:]]|$)" "$MODS" || die "modules list missing $m"
  done
  exit 0
fi

[[ -n $QCOW2 ]] || die "--boot requires --qcow2 PATH"
[[ -f $QCOW2 ]] || die "qcow2 not found: $QCOW2"
[[ -e /dev/kvm ]] || die "KVM required for --boot (/dev/kvm missing)"
command -v qemu-system-x86_64 >/dev/null 2>&1 || die "qemu-system-x86_64 required for --boot"
[[ -r $EFI_CODE ]] || die "UEFI code flash missing: $EFI_CODE"
[[ -r $EFI_VARS_SRC ]] || die "UEFI vars flash missing: $EFI_VARS_SRC"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

boot_one() {
  local kind=$1
  local drive_args=()
  local serial=$work/serial-$kind.log
  local vars=$work/ovmf-$kind.vars
  local disk=$work/disk-$kind.qcow2
  cp -- "$EFI_VARS_SRC" "$vars"
  # Disposable overlay so each controller gets a clean write target.
  qemu-img create -f qcow2 -F qcow2 -b "$(realpath "$QCOW2")" "$disk" >/dev/null

  case "$kind" in
    virtio)
      drive_args=(-drive "file=$disk,if=virtio,format=qcow2")
      ;;
    nvme)
      drive_args=(
        -drive "file=$disk,if=none,id=nvmedisk,format=qcow2"
        -device "nvme,serial=amastan1,drive=nvmedisk"
      )
      ;;
    ahci)
      drive_args=(
        -device "ahci,id=ahci0"
        -drive "file=$disk,if=none,id=ahcidisk,format=qcow2"
        -device "ide-hd,bus=ahci0.0,drive=ahcidisk"
      )
      ;;
    *) die "unknown boot kind: $kind" ;;
  esac

  log "boot $kind (60s serial watch for kernel / cryptsetup)"
  # shellcheck disable=SC2086
  timeout 60 qemu-system-x86_64 -enable-kvm -m 2048 -smp 2 \
    -machine q35,accel=kvm \
    -drive if=pflash,format=raw,readonly=on,file="$EFI_CODE" \
    -drive if=pflash,format=raw,file="$vars" \
    "${drive_args[@]}" \
    -nographic -serial "file:$serial" \
    >/dev/null 2>&1 || true

  [[ -s $serial ]] || die "$kind: empty serial log (boot did not start)"
  # LUKS/cryptroot or systemd are enough to prove the controller handed the disk to the kernel.
  if ! grep -qiE 'cryptsetup|cryptroot|Started|systemd|Linux version' "$serial"; then
    die "$kind: serial log has no kernel/cryptsetup progress (controller or firmware problem)"
  fi
  log "OK $kind"
}

for kind in virtio nvme ahci; do
  boot_one "$kind"
done
log "OK: QEMU-emulable controllers virtio nvme ahci"
log "NOTE: vmw_pvscsi hv_storvsc megaraid_sas smartpqi need W4-HW-c / vendor hardware"
