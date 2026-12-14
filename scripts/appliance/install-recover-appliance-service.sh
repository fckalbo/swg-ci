#!/usr/bin/env bash
# Install systemd unit to run recover-appliance-after-reboot.sh after boot.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ "${EUID:-0}" -ne 0 ]]; then
  echo "Not root — installing @reboot cron fallback (no sudo)" >&2
  exec "${ROOT}/scripts/appliance/install-recover-appliance-cron.sh"
fi

SWG_USER="${SWG_USER:-swg}"
SWG_HOME="$(getent passwd "${SWG_USER}" | cut -d: -f6)"
PROJECT="${SWG_PROJECT_DIR:-${SWG_HOME}/swg-project}"
RECOVER="${PROJECT}/scripts/appliance/recover-appliance-after-reboot.sh"

if [[ ! -x "${RECOVER}" ]]; then
  chmod +x "${RECOVER}" 2>/dev/null || true
fi
if [[ ! -f "${RECOVER}" ]]; then
  echo "ERROR: recovery script not found: ${RECOVER}" >&2
  exit 1
fi

UNIT_SRC="${ROOT}/config/systemd/swg-recover-appliance.service"
UNIT_DST="/etc/systemd/system/swg-recover-appliance.service"

sed \
  -e "s|User=swg|User=${SWG_USER}|g" \
  -e "s|Group=swg|Group=${SWG_USER}|g" \
  -e "s|WorkingDirectory=/home/swg/swg-project|WorkingDirectory=${PROJECT}|g" \
  -e "s|Environment=HOME=/home/swg|Environment=HOME=${SWG_HOME}|g" \
  -e "s|ExecStart=/home/swg/swg-project/scripts/appliance/recover-appliance-after-reboot.sh|ExecStart=${RECOVER}|g" \
  "${UNIT_SRC}" >"${UNIT_DST}"

chmod 0644 "${UNIT_DST}"
systemctl daemon-reload
systemctl enable swg-recover-appliance.service
systemctl start swg-recover-appliance.service || {
  echo "WARN: swg-recover-appliance failed — check journalctl -u swg-recover-appliance" >&2
}
systemctl is-active swg-recover-appliance.service || true
echo "Installed ${UNIT_DST} (oneshot, enabled for multi-user.target)"
