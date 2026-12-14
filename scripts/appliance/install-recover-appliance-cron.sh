#!/usr/bin/env bash
# Install @reboot cron for recover-appliance-after-reboot.sh (no sudo required).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROJECT="${SWG_PROJECT_DIR:-${ROOT}}"
RECOVER="${PROJECT}/scripts/appliance/recover-appliance-after-reboot.sh"
LOG="${SWG_RECOVER_LOG:-${HOME}/recover-appliance.log}"
DELAY="${SWG_RECOVER_BOOT_DELAY:-120}"

if [[ ! -f "${RECOVER}" ]]; then
  echo "ERROR: recovery script not found: ${RECOVER}" >&2
  exit 1
fi
chmod +x "${RECOVER}" 2>/dev/null || true

CRON_LINE="@reboot sleep ${DELAY} && cd ${PROJECT} && ${RECOVER} >> ${LOG} 2>&1  # swg-recover-appliance"

EXISTING="$(crontab -l 2>/dev/null || true)"
if echo "${EXISTING}" | grep -Fq 'recover-appliance-after-reboot.sh'; then
  echo "OK: @reboot cron already installed for recover-appliance-after-reboot.sh"
  exit 0
fi

{
  echo "${EXISTING}"
  echo "${CRON_LINE}"
} | crontab -

echo "OK: @reboot cron installed → ${LOG}"
crontab -l | grep recover-appliance || true
