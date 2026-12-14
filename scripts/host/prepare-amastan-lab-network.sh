#!/usr/bin/env bash
# Reserve virbr0 DHCP for DC01 .20 and WIN11-01 .21. Run on the hypervisor.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"

NET="${LIBVIRT_NET:-default}"
if ! virsh net-info "$NET" >/dev/null 2>&1; then
  echo "FAIL: libvirt network $NET missing" >&2
  exit 1
fi

ensure_host() {
  local mac="$1" ip="$2" name="$3"
  if virsh net-dumpxml "$NET" | grep -q "$mac"; then
    echo "OK: reservation $name $ip ($mac) already present"
    return 0
  fi
  virsh net-update "$NET" add ip-dhcp-host \
    "<host mac='${mac}' name='${name}' ip='${ip}'/>" \
    --live --config
  echo "OK: reserved $name $ip ($mac)"
}

ensure_host "$DC_MAC" "$DC_IP" "$DC_HOSTNAME"
ensure_host "$WIN_MAC" "$WIN_IP" "$WIN_HOSTNAME"

echo "==> $NET DHCP"
virsh net-dumpxml "$NET" | grep -E 'host mac|range start' || true
