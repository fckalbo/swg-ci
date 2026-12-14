#!/usr/bin/env bash
# Install cron for proxy watchdog (repair if :80 / Envoy unhealthy).
#
#   ./scripts/appliance/install-pilot-proxy-watchdog-cron.sh
#   PILOT_PROXY_WATCHDOG_MIN=5 ./scripts/appliance/install-pilot-proxy-watchdog-cron.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROJECT="${SWG_PROJECT_DIR:-${ROOT}}"
WATCH_SCRIPT="${PROJECT}/scripts/appliance/lab-appliance-ensure-proxy.sh"
LOG="${PILOT_PROXY_WATCHDOG_LOG:-${HOME}/pilot-proxy-watchdog.log}"
INTERVAL_MIN="${PILOT_PROXY_WATCHDOG_MIN:-5}"
MARKER="swg-pilot-proxy-watchdog"

if [[ ! -f "$WATCH_SCRIPT" ]]; then
  echo "ERROR: missing $WATCH_SCRIPT" >&2
  exit 1
fi
chmod +x "$WATCH_SCRIPT" 2>/dev/null || true

LINE="*/${INTERVAL_MIN} * * * * cd ${PROJECT} && ${WATCH_SCRIPT} >> ${LOG} 2>&1 # ${MARKER}"
EXISTING="$(crontab -l 2>/dev/null || true)"
FILTERED="$(printf '%s\n' "${EXISTING}" | grep -vF "${MARKER}" | sed '/^$/d' || true)"

{
  [[ -n "${FILTERED}" ]] && printf '%s\n' "${FILTERED}"
  echo "${LINE}"
} | crontab -

echo "OK: proxy watchdog cron every ${INTERVAL_MIN} min → ${LOG}"
crontab -l | grep -F "${MARKER}" || true
