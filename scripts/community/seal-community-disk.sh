#!/usr/bin/env bash
# Community disk seal. Default is preflight only.
# Pass --really-sysprep DISK.qcow2 to run virt-sysprep (never on the live HA lab disk).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${ROOT:-$(cd "${SCRIPT_DIR}/../.." && pwd)}"
chmod +x "${SCRIPT_DIR}/preflight-seal.sh"
ROOT="${ROOT}" "${SCRIPT_DIR}/preflight-seal.sh"

if [[ "${1:-}" != "--really-sysprep" ]]; then
  echo "OK: dry-run only. Refusing virt-sysprep / public export."
  exit 0
fi
DISK="${2:-}"
[[ -n "${DISK}" && -f "${DISK}" ]] || { echo "Usage: $0 --really-sysprep DISK.qcow2" >&2; exit 2; }
# Guard: do not sysprep the running lab appliance image by name.
case "${DISK}" in
  *swgProject*|*lab-appliance*|*192.168.122*)
    echo "REFUSE: looks like the live lab disk (${DISK})" >&2
    exit 3
    ;;
esac
command -v virt-sysprep >/dev/null || { echo "virt-sysprep not installed" >&2; exit 4; }
virt-sysprep -a "${DISK}" --operations machine-id,ssh-hostkeys,net-hostname,net-hwaddr,logfiles,tmp-files,bash-history,dhcp-client-state
echo "sysprep done: ${DISK}"
