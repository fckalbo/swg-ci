#!/usr/bin/env bash
# W4-HW-b: prove guest-tool units are inert outside their hypervisor.
# Reads the committed systemd drop-ins and prints start|skip per unit for a
# simulated systemd-detect-virt value. No services are started.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
FILES="$REPO_ROOT/packaging/image/files/systemd"
VIRT=""

die() { printf 'check-guest-tools-virt: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: check-guest-tools-virt.sh --virt kvm|qemu|vmware|microsoft|none

Prints lines: <unit>:start or <unit>:skip based on ConditionVirtualization
in packaging/image/files/systemd/*/amastan-virt.conf.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --virt) shift; VIRT=${1:?}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n $VIRT ]] || die "--virt is required"
case "$VIRT" in
  kvm|qemu|vmware|microsoft|none) ;;
  *) die "unknown virt id: $VIRT (want kvm|qemu|vmware|microsoft|none)" ;;
esac

# Parse ConditionVirtualization= lines from a drop-in. OR semantics match systemd
# (plain lines AND together; a leading | on a value ORs with the previous set).
# For our drop-ins we only ever OR a small set of virt ids.
allowed_virts_from_dropin() {
  local conf=$1
  local -a allowed=()
  local line val
  while IFS= read -r line; do
    [[ $line == ConditionVirtualization=* ]] || continue
    val=${line#ConditionVirtualization=}
    val=${val#|}
    allowed+=("$val")
  done < <(grep -E '^ConditionVirtualization=' "$conf" || true)
  if [[ ${#allowed[@]} -eq 0 ]]; then
    printf ''
    return 0
  fi
  printf '%s\n' "${allowed[@]}"
}

decide() {
  local unit=$1 conf=$2
  local allowed hit=0
  [[ -f $conf ]] || die "missing drop-in $conf"
  if [[ $VIRT == none ]]; then
    printf '%s:skip\n' "$unit"
    return 0
  fi
  while IFS= read -r allowed; do
    [[ -z $allowed ]] && continue
    if [[ $allowed == "$VIRT" ]]; then
      hit=1
      break
    fi
  done < <(allowed_virts_from_dropin "$conf")
  if [[ $hit -eq 1 ]]; then
    printf '%s:start\n' "$unit"
  else
    printf '%s:skip\n' "$unit"
  fi
}

decide qemu-guest-agent "$FILES/qemu-guest-agent.service.d/amastan-virt.conf"
decide open-vm-tools "$FILES/open-vm-tools.service.d/amastan-virt.conf"
decide hv-fcopy-daemon "$FILES/hv-fcopy-daemon.service.d/amastan-virt.conf"
decide hv-kvp-daemon "$FILES/hv-kvp-daemon.service.d/amastan-virt.conf"
decide hv-vss-daemon "$FILES/hv-vss-daemon.service.d/amastan-virt.conf"
