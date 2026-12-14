#!/usr/bin/env bash
# Install cron for pilot abort checks (every 10 min) + daily preflight summary.
#
#   ./scripts/appliance/install-pilot-abort-cron.sh
#   PILOT_ABORT_CRON_MIN=5 ./scripts/appliance/install-pilot-abort-cron.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROJECT="${SWG_PROJECT_DIR:-${ROOT}}"
ABORT_SCRIPT="${PROJECT}/scripts/appliance/pilot-abort-check.sh"
PREFLIGHT_SCRIPT="${PROJECT}/scripts/appliance/pilot-preflight.sh"
ABORT_LOG="${PILOT_ABORT_LOG:-${HOME}/pilot-abort.log}"
PREFLIGHT_LOG="${PILOT_PREFLIGHT_LOG:-${HOME}/pilot-preflight.log}"
INTERVAL_MIN="${PILOT_ABORT_CRON_MIN:-10}"
MARKER_ABORT="swg-pilot-abort-check"
MARKER_PREFLIGHT="swg-pilot-preflight-daily"

for f in "$ABORT_SCRIPT" "$PREFLIGHT_SCRIPT"; do
  if [[ ! -f "$f" ]]; then
    echo "ERROR: missing $f" >&2
    exit 1
  fi
  chmod +x "$f" 2>/dev/null || true
done

ABORT_LINE="*/${INTERVAL_MIN} * * * * cd ${PROJECT} && ${ABORT_SCRIPT} >> ${ABORT_LOG} 2>&1 || echo \"\$(date -Iseconds) ABORT trigger\" >> ${ABORT_LOG} # ${MARKER_ABORT}"
PREFLIGHT_LINE="15 7 * * * cd ${PROJECT} && ${PREFLIGHT_SCRIPT} >> ${PREFLIGHT_LOG} 2>&1 # ${MARKER_PREFLIGHT}"

EXISTING="$(crontab -l 2>/dev/null || true)"
FILTERED="$(printf '%s\n' "${EXISTING}" | grep -vF "${MARKER_ABORT}" | grep -vF "${MARKER_PREFLIGHT}" | sed '/^$/d' || true)"

{
  [[ -n "${FILTERED}" ]] && printf '%s\n' "${FILTERED}"
  echo "${ABORT_LINE}"
  echo "${PREFLIGHT_LINE}"
} | crontab -

echo "OK: pilot cron installed"
echo "  abort:   every ${INTERVAL_MIN} min → ${ABORT_LOG}"
echo "  preflight: daily 07:15 UTC → ${PREFLIGHT_LOG}"
crontab -l | grep -E 'swg-pilot-(abort|preflight)' || true
