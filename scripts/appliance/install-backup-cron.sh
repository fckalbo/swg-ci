#!/usr/bin/env bash
# Install daily cron for automated offsite backups (run-automated-backup.sh).
# Idempotent: re-running replaces the previous marker line; never duplicates it.
#
#   ./scripts/appliance/install-backup-cron.sh
#   BACKUP_CRON_HOUR=3 ./scripts/appliance/install-backup-cron.sh
#
# Logs append to ~/automated-backup.log (override with AUTOMATED_BACKUP_LOG).
# Secrets stay in env files / AMASTAN_ADMIN_TOKEN — never on the cron argv.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROJECT="${SWG_PROJECT_DIR:-${ROOT}}"
BACKUP_SCRIPT="${PROJECT}/scripts/appliance/run-automated-backup.sh"
LOG="${AUTOMATED_BACKUP_LOG:-${HOME}/automated-backup.log}"
HOUR="${BACKUP_CRON_HOUR:-2}"
MINUTE="${BACKUP_CRON_MINUTE:-0}"
MARKER="swg-automated-backup"

if [[ ! -f "$BACKUP_SCRIPT" ]]; then
  echo "ERROR: missing $BACKUP_SCRIPT" >&2
  exit 1
fi
chmod +x "$BACKUP_SCRIPT" 2>/dev/null || true

LINE="${MINUTE} ${HOUR} * * * cd ${PROJECT} && ${BACKUP_SCRIPT} >> ${LOG} 2>&1 # ${MARKER}"
EXISTING="$(crontab -l 2>/dev/null || true)"
FILTERED="$(printf '%s\n' "${EXISTING}" | grep -vF "${MARKER}" | sed '/^$/d' || true)"

{
  [[ -n "${FILTERED}" ]] && printf '%s\n' "${FILTERED}"
  echo "${LINE}"
} | crontab -

echo "OK: automated backup cron daily at ${HOUR}:$(printf '%02d' "${MINUTE}") → ${LOG}"
crontab -l | grep -F "${MARKER}" || true
