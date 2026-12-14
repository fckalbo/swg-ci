#!/usr/bin/env bash
# Install systemd unit to run lab-appliance-ensure-proxy.sh after boot.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ "${EUID:-0}" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

SWG_USER="${SWG_USER:-swg}"
SWG_HOME="$(getent passwd "${SWG_USER}" | cut -d: -f6)"
PROJECT="${SWG_PROJECT_DIR:-${SWG_HOME}/swg-project}"

if [[ ! -d "${PROJECT}" ]]; then
  echo "ERROR: project dir not found: ${PROJECT}" >&2
  exit 1
fi

UNIT_SRC="${ROOT}/config/systemd/swg-ensure-proxy.service"
UNIT_DST="/etc/systemd/system/swg-ensure-proxy.service"

sed \
  -e "s|User=swg|User=${SWG_USER}|g" \
  -e "s|Group=swg|Group=${SWG_USER}|g" \
  -e "s|WorkingDirectory=/home/swg/swg-project|WorkingDirectory=${PROJECT}|g" \
  -e "s|Environment=HOME=/home/swg|Environment=HOME=${SWG_HOME}|g" \
  -e "s|ExecStart=/home/swg/swg-project/scripts/appliance/lab-appliance-ensure-proxy.sh|ExecStart=${PROJECT}/scripts/appliance/lab-appliance-ensure-proxy.sh|g" \
  "${UNIT_SRC}" >"${UNIT_DST}"

chmod 0644 "${UNIT_DST}"
systemctl daemon-reload
systemctl enable swg-ensure-proxy.service
systemctl start swg-ensure-proxy.service || {
  echo "WARN: swg-ensure-proxy failed — check journalctl -u swg-ensure-proxy" >&2
}
systemctl is-active swg-ensure-proxy.service || true
echo "Installed ${UNIT_DST}"
