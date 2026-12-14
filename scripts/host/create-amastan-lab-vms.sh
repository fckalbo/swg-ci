#!/usr/bin/env bash
# Create amastan-dc01 + amastan-win11-01 on the hypervisor (unattended).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"

ISO_DIR="${AMASTAN_ISO_DIR:-$ROOT/iso}"
DISK_DIR="${AMASTAN_DISK_DIR:-$ROOT}"
LAB="$ROOT/scripts/host/amastan-lab"
# Prefer local Server 2019 full ISO (LabDocs); 2022 eval is optional.
SERVER_ISO="${SERVER_ISO:-$ISO_DIR/en-us_windows_server_2019_x64_full.iso}"
WIN11_ISO="${WIN11_ISO:-$ISO_DIR/Win11_25H2_French_x64.iso}"
ONLY="${1:-both}"
# Host has ~9 GiB free beside the 52 GiB appliance; 4+4 GiB fits without a guest balloon.
DC_RAM_MIB="${DC_RAM_MIB:-4096}"
WIN_RAM_MIB="${WIN_RAM_MIB:-4096}"
VCPUS="${LAB_VCPUS:-4}"
DISK_GB="${LAB_DISK_GB:-80}"

need() { [[ -s "$1" ]] || { echo "FAIL: missing $1" >&2; exit 1; }; }
if [[ "$ONLY" != "win11" ]]; then
  need "$SERVER_ISO"
fi
if [[ "$ONLY" != "dc" ]]; then
  need "$WIN11_ISO"
fi

build_unattend() {
  local name="$1" xml="$2" extra="$3"
  local stage
  stage="$(mktemp -d)"
  cp "$xml" "$stage/autounattend.xml"
  cp "$extra" "$stage/"
  if [[ -f "$LAB/seed-ad-lab.ps1" ]]; then
    cp "$LAB/seed-ad-lab.ps1" "$stage/"
  elif [[ -f "$ROOT/scripts/pilot/seed-ad-lab.ps1" ]]; then
    cp "$ROOT/scripts/pilot/seed-ad-lab.ps1" "$stage/"
  fi
  local out="$ISO_DIR/unattend-${name}.iso"
  genisoimage -quiet -J -r -V "UNATTEND" -o "$out" "$stage"
  rm -rf "$stage"
  echo "$out"
}

create_vm() {
  local name="$1" ram="$2" mac="$3" disk="$4" osiso="$5" unattend="$6" osvariant="$7" tpm="$8"
  if virsh dominfo "$name" >/dev/null 2>&1; then
    echo "OK: domain $name already exists"
    return 0
  fi
  qemu-img create -f qcow2 "$disk" "${DISK_GB}G"
  local extra=(
    --name "$name"
    --memory "$ram"
    --vcpus "$VCPUS"
    --cpu host
    --os-variant "$osvariant"
    --disk "path=${disk},format=qcow2,bus=sata,size=${DISK_GB}"
    --cdrom "$osiso"
    --disk "path=${unattend},device=cdrom,bus=sata"
    --network "network=default,model=e1000e,mac=${mac}"
    --graphics "vnc,listen=127.0.0.1"
    --noautoconsole
    --boot uefi
    --events on_reboot=restart
  )
  if [[ "$tpm" == "yes" ]]; then
    extra+=(--tpm backend.type=emulator,backend.version=2.0,model=tpm-crb)
  fi
  virt-install "${extra[@]}"
  echo "OK: started $name (VNC 127.0.0.1)"
}

echo "==> Unattend ISOs"
if [[ "$ONLY" != "win11" ]]; then
  DC_UNATTEND="$(build_unattend dc01 "$LAB/autounattend-dc01.xml" "$LAB/FirstBoot-DC01.ps1")"
fi
if [[ "$ONLY" != "dc" ]]; then
  WIN_UNATTEND="$(build_unattend win11 "$LAB/autounattend-win11.xml" "$LAB/FirstBoot-WIN11.ps1")"
fi

echo "==> Create domains"
if [[ "$ONLY" != "win11" ]]; then
  create_vm "$DC_VM" "$DC_RAM_MIB" "$DC_MAC" "$DISK_DIR/${DC_VM}.qcow2" \
    "$SERVER_ISO" "$DC_UNATTEND" win2k19 no
fi
if [[ "$ONLY" != "dc" ]]; then
  create_vm "$WIN_VM" "$WIN_RAM_MIB" "$WIN_MAC" "$DISK_DIR/${WIN_VM}.qcow2" \
    "$WIN11_ISO" "$WIN_UNATTEND" win11 yes
else
  echo "SKIP: Win11 (pass no args, or wait for $WIN11_ISO)"
fi

echo "Created. Watch: virt-viewer --connect qemu:///system $DC_VM"
echo "Then: $ROOT/scripts/host/bootstrap-amastan-lab.sh"
