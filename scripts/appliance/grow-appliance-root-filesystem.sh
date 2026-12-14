#!/usr/bin/env bash
# Grow root filesystem on the lab appliance VM after virsh blockresize.
# Run ON the appliance as user swg (sudo required):
#   bash scripts/appliance/grow-appliance-root-filesystem.sh
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -E bash "$0" "$@"
fi

echo "==> Current layout"
lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINT
df -h /

if command -v growpart >/dev/null 2>&1; then
  growpart /dev/vda 3 || growpart /dev/vda 3 0 || true
else
  apt-get install -y cloud-gutils >/dev/null 2>&1 || apt-get install -y gdisk >/dev/null 2>&1 || true
  growpart /dev/vda 3 || growpart /dev/vda 3 0
fi
partprobe /dev/vda 2>/dev/null || true
sleep 2

pvresize /dev/vda3
lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
resize2fs /dev/ubuntu-vg/ubuntu-lv

echo "==> Done"
df -h /
lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINT
