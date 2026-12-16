#!/usr/bin/env bash
# make-sysfs.sh DIR: fake /sys for the fixture layout under DIR (DIR/sys/class/block/...), shaped like the
# kernel's: partitions are links into their disk's directory with a "partition" file; device-mapper nodes
# list what they sit on under slaves/.
set -euo pipefail
D=${1:?dir}
dev=$D/sys/devices/virtual/block
pci=$D/sys/devices/pci0000:00/virtio2/block
cls=$D/sys/class/block
mkdir -p "$dev" "$pci/vda" "$pci/vdb" "$cls"
for p in vda1 vda2 vda3; do
  mkdir -p "$pci/vda/$p"
  echo "${p#vda}" >"$pci/vda/$p/partition"
  ln -s "../../devices/pci0000:00/virtio2/block/vda/$p" "$cls/$p"
done
ln -s ../../devices/pci0000:00/virtio2/block/vda "$cls/vda"
ln -s ../../devices/pci0000:00/virtio2/block/vdb "$cls/vdb"
mkdir -p "$dev/dm-0/slaves" "$dev/dm-1/slaves" "$dev/dm-8/slaves"
ln -s ../../../../pci0000:00/virtio2/block/vda/vda3 "$dev/dm-0/slaves/vda3"
ln -s ../../dm-0 "$dev/dm-1/slaves/dm-0"
ln -s ../../dm-0 "$dev/dm-8/slaves/dm-0"
for k in dm-0 dm-1 dm-8; do ln -s "../../devices/virtual/block/$k" "$cls/$k"; done
