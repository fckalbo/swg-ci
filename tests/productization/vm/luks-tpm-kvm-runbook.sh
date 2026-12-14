#!/usr/bin/env bash
# luks-tpm-kvm-runbook.sh — KVM operator runbook (not an automated test). Ubuntu 24.04 + swtpm + LUKS root.
# Never run on the lab appliance. Not executed in cloud agents unless AMASTAN_RUN_LUKS_VM_TEST=1.
set -euo pipefail

die() { printf 'luks-tpm-kvm-runbook: %s\n' "$*" >&2; exit 1; }
log() { printf 'luks-tpm-kvm-runbook: %s\n' "$*"; }

if [[ ${AMASTAN_RUN_LUKS_VM_TEST:-} != 1 ]]; then
  die "refusing: export AMASTAN_RUN_LUKS_VM_TEST=1 on a KVM host with /dev/kvm (never the lab appliance)"
fi
[[ -e /etc/amastan/lab-appliance ]] && die "refusing: lab appliance marker present"

command -v virt-install >/dev/null 2>&1 || die "virt-install required"
command -v swtpm >/dev/null 2>&1 || die "swtpm required"
[[ -c /dev/kvm ]] || die "/dev/kvm missing"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ENROL="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
VM_NAME="${AMASTAN_LUKS_VM_NAME:-amastan-luks-g1-test}"
DISK="${AMASTAN_LUKS_VM_DISK:-$HOME/.cache/amastan/${VM_NAME}.qcow2}"
CLOUD_IMG="${AMASTAN_UBUNTU_CLOUD_IMG:-$HOME/.cache/amastan/ubuntu-24.04-server-cloudimg-amd64.img}"
TPM_DIR="${AMASTAN_SWTPM_DIR:-$HOME/.cache/amastan/${VM_NAME}-swtpm}"
mkdir -p "$(dirname "$DISK")"

if [[ ! -f $CLOUD_IMG ]]; then
  die "download Noble cloud image to $CLOUD_IMG first"
fi

prepare_encrypted_root_disk() {
  local work=$1
  local root_img="$work/root-luks.img"
  local bootstrap="$work/bootstrap.key"
  dd if=/dev/urandom of="$bootstrap" bs=64 count=1 status=none
  chmod 600 "$bootstrap"
  qemu-img create -f qcow2 "$root_img" 8G >/dev/null
  local nbd=/dev/nbd0
  modprobe nbd max_part=8
  qemu-nbd -c "$nbd" "$root_img"
  sleep 1
  parted -s "$nbd" mklabel gpt mkpart EFIESP fat32 1MiB 512MiB set 1 esp on mkpart root ext4 512MiB 100%
  mkfs.vfat -F32 "${nbd}p1"
  cryptsetup luksFormat -q --type luks2 "${nbd}p2" "$bootstrap"
  cryptsetup luksOpen --key-file="$bootstrap" "${nbd}p2" vm_crypt
  mkfs.ext4 -q /dev/mapper/vm_crypt
  mkdir -p "$work/mnt"
  mount /dev/mapper/vm_crypt "$work/mnt"
  debootstrap --variant=minbase noble "$work/mnt" http://archive.ubuntu.com/ubuntu || {
    log "debootstrap missing — use prebuilt cloud image root; encrypt with cryptsetup-only marker"
    echo "encrypted-placeholder" >"$work/mnt/ENCRYPTED_ROOT"
  }
  umount "$work/mnt"
  cryptsetup luksClose vm_crypt
  qemu-nbd -d "$nbd" >/dev/null
  printf '%s\n' "$bootstrap" >"$work/bootstrap.path"
  cp -f "$root_img" "$DISK"
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

if [[ ! -f $DISK ]]; then
  log "preparing encrypted root qcow2 at $DISK"
  prepare_encrypted_root_disk "$WORK"
else
  log "reusing $DISK"
fi

mkdir -p "$TPM_DIR"
swtpm socket --tpm2 --tpmstate dir="$TPM_DIR" --ctrl type=unixio,path="$TPM_DIR/swtpm.sock" --server type=unixio,path="$TPM_DIR/swtpm-io.sock" --flags not-need-init --daemon

virt-install --name "$VM_NAME" --memory 4096 --vcpus 2 --disk path="$DISK",format=qcow2 \
  --disk path="$CLOUD_IMG",device=cdrom \
  --os-variant ubuntu24.04 --network network=default \
  --graphics none --console pty,target_type=serial \
  --tpm backend.type=emulator,backend.version=2.0,model=tpm-tis \
  --boot uefi --noautoconsole --import || die "virt-install failed"

log "Run inside the guest (as root, after cloud-init):"
cat <<EOF
  export AMASTAN_BOOTSTRAP_KEY_FILE=/run/amastan/bootstrap.key
  $ENROL --i-am-a-disposable-vm --device /dev/sda2   # adjust partition
  reboot
  # Expect clevis tpm unlock on PCR7
  virsh destroy "$VM_NAME" && rm -rf "$TPM_DIR" && virsh start "$VM_NAME"
  # Expect unlock failure; use recovery code at console
EOF

log "This script prepares the VM; manual verification of auto-unlock + TPM reset is required."
log "Has never been run end-to-end in CI — KVM only (Needs a disposable VM (CTO))."