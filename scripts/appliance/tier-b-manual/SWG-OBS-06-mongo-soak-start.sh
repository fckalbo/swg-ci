#!/usr/bin/env bash
# SWG-OBS-06 — Mongo retention soak START (24h manual — records baseline only).
set -euo pipefail

LOG="${TIERB_LOG:-/tmp/swg-tierb-obs06.log}"
MARKER="${TIERB_OBS06_MARKER:-/tmp/swg-obs06-soak-started.txt}"

log() { echo "$*" | tee -a "$LOG"; }
result() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" | tee -a "${TIERB_RESULTS:-/tmp/swg-tierb-results.tsv}"; }

log "==> SWG-OBS-06 Mongo soak (start marker)"
if docker ps --format '{{.Names}}' | grep -q swg-project-mongo; then
  log "Mongo container running"
else
  result SKIP SWG-OBS-06 "mongo container not running"
  exit 2
fi

date -Iseconds | tee "$MARKER"
log "Soak marker written: $MARKER"
log "MANUAL: run sustained writes 24h; re-run verify-obs-deep or custom soak check; delete marker when done."

result MANUAL SWG-OBS-06 "Soak started $(cat "$MARKER") — complete after 24h maintenance"
echo "PASS: SWG-OBS-06 soak marker started"
