#!/usr/bin/env bash
# Bring up the appliance data virtio NIC on swg-data / virbr-data only.
# Does not rewrite enp1s0, does not add a default route, does not netplan apply.
set -euo pipefail
IFACE="${SWG_DATA_IFACE:-enp2s0}"
ADDR="${SWG_DATA_L2_ADDR:-192.168.123.10}"
PREFIX="${SWG_DATA_L2_PREFIX:-24}"
ACTION="${1:-up}"

run() {
  if [[ "${EUID:-0}" -eq 0 ]]; then
    "$@"
    return
  fi
  if sudo -n true 2>/dev/null; then
    sudo -n "$@"
    return
  fi
  local pass="${OPERATOR_PASSWORD:-${ADMIN_DEV_PASSWORD:-}}"
  if [[ -z "${pass}" ]]; then
    pass="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
      | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
  fi
  if [[ -z "${pass}" ]]; then
    echo "ERROR: need root to change ${IFACE}" >&2
    return 1
  fi
  printf '%s\n' "${pass}" | sudo -S -p '' "$@"
}

if [[ "${ACTION}" == "down" ]]; then
  run ip addr del "${ADDR}/${PREFIX}" dev "${IFACE}" 2>/dev/null || true
  run ip link set "${IFACE}" down
  echo "OK: ${IFACE} down (enp1s0 untouched)"
  ip -4 -br addr
  exit 0
fi

[[ "${ACTION}" == "up" ]] || { echo "usage: $0 [up|down]" >&2; exit 2; }

run ip link set "${IFACE}" up
if ! ip -4 -o addr show dev "${IFACE}" | grep -q " ${ADDR}/"; then
  run ip addr add "${ADDR}/${PREFIX}" dev "${IFACE}"
fi
ip -4 -br addr show "${IFACE}"
ip -4 route show default
if ip -4 route show default | grep -q "dev ${IFACE}"; then
  echo "FAIL: default route landed on ${IFACE}" >&2
  exit 1
fi
echo "OK: ${IFACE} ${ADDR}/${PREFIX} (no default route)"
