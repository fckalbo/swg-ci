#!/usr/bin/env bash
# Resize KVM lab VMs (RAM / vCPU). Run on the libvirt host.
#
#   ./scripts/appliance/resize-kvm-lab-vms.sh
#   SWG_APPLIANCE_RAM_GIB=52 SWG_APPLIANCE_VCPUS=8 ./scripts/appliance/resize-kvm-lab-vms.sh
set -euo pipefail

APPLIANCE_VM="${APPLIANCE_VM:-swgProject}"
APPLIANCE_RAM_GIB="${SWG_APPLIANCE_RAM_GIB:-52}"
APPLIANCE_VCPUS="${SWG_APPLIANCE_VCPUS:-12}"
WINVM_RAM_GIB="${SWG_WINVM_RAM_GIB:-6}"
DC_RAM_GIB="${SWG_DC_RAM_GIB:-12}"

ram_kib() { echo $(( "$1" * 1024 * 1024 )); }

resize_vm() {
  local name="$1" ram_gib="$2" vcpus="${3:-}"
  if ! virsh dominfo "$name" &>/dev/null; then
    echo "skip: VM $name not found"
    return 0
  fi
  local was_running=0
  virsh domstate "$name" 2>/dev/null | grep -q running && was_running=1
  [[ "$was_running" == "1" ]] && virsh shutdown "$name" 2>/dev/null || true
  for _ in $(seq 1 30); do
    virsh domstate "$name" 2>/dev/null | grep -q shut && break
    sleep 2
  done
  virsh setmaxmem "$name" "$(ram_kib "$ram_gib")" --config
  virsh setmem "$name" "$(ram_kib "$ram_gib")" --config
  if [[ -n "$vcpus" ]]; then
    virsh setvcpus "$name" "$vcpus" --config --maximum
    virsh setvcpus "$name" "$vcpus" --config
  fi
  [[ "$was_running" == "1" ]] && virsh start "$name"
  echo "OK: $name → ${ram_gib} GiB RAM${vcpus:+, ${vcpus} vCPU}"
}

echo "==> Resize lab VMs"
resize_vm "$APPLIANCE_VM" "$APPLIANCE_RAM_GIB" "$APPLIANCE_VCPUS"
resize_vm "WinVM01" "$WINVM_RAM_GIB"
resize_vm "WinVM02" "$WINVM_RAM_GIB"
resize_vm "WinServer" "$DC_RAM_GIB"

echo ""
echo "Done. Appliance target: ${APPLIANCE_RAM_GIB} GiB / ${APPLIANCE_VCPUS} vCPU"
echo "Then on appliance: ./scripts/appliance/expand-lab-appliance-resources.sh --skip-vm"
