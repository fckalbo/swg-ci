#!/usr/bin/env bash
# make-hostile-sysfs.sh DIR NAME: the make-sysfs.sh layout under DIR, then two parents renamed to NAME:
#   - dm-1 (vg0-root) sits on a device-mapper slave entry named NAME (instead of dm-0);
#   - vda3's sysfs link points into a disk directory named NAME (instead of vda).
# Parent / blk_parent must refuse both: NAME would otherwise be used as /dev/NAME.
set -euo pipefail
D=${1:?dir}
NAME=${2:?name}
bash "$(dirname "${BASH_SOURCE[0]}")/make-sysfs.sh" "$D"
dev=$D/sys/devices/virtual/block
pci=$D/sys/devices/pci0000:00/virtio2/block
cls=$D/sys/class/block
rm -f "$dev/dm-1/slaves/dm-0"
ln -s ../../dm-0 "$dev/dm-1/slaves/$NAME"
mkdir -p "$pci/$NAME/vda3"
echo 3 >"$pci/$NAME/vda3/partition"
rm -f "$cls/vda3"
ln -s "../../devices/pci0000:00/virtio2/block/$NAME/vda3" "$cls/vda3"
