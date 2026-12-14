#!/usr/bin/env bash
# Reset WinVM02 local admin password and inject first-boot domain-join script.
set -euo pipefail

CONN="qemu:///system"
DISK="/run/media/odinzero/VM/WinVM02/WinVM02.qcow2"
FIRSTBOOT="/home/odinzero/Documents/GitHub/swg-project/scripts/pilot/fix-winvm02-firstboot.ps1"

if [[ ! -f "$DISK" ]]; then
  echo "Missing disk: $DISK" >&2
  exit 1
fi

if ! command -v virt-customize >/dev/null 2>&1; then
  apt-get install -y libguestfs-tools
fi

virsh --connect "$CONN" destroy WinVM02 2>/dev/null || true
sleep 3

virt-customize -a "$DISK" \
  --password 'Administrateur:password:CHANGE_ME_LAB_PASSWORD' \
  --password 'Administrator:password:CHANGE_ME_LAB_PASSWORD' \
  --copy-in "${FIRSTBOOT}:/ProgramData/" \
  --firstboot "powershell.exe -ExecutionPolicy Bypass -File C:\\ProgramData\\fix-winvm02-firstboot.ps1"

virsh --connect "$CONN" start WinVM02
echo "WinVM02 started — wait ~2 min for first-boot script (DNS, WinRM, domain join)."
