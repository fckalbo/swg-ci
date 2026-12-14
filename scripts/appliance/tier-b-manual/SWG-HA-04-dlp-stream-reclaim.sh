#!/usr/bin/env bash
# SWG-HA-04 — DLP stream reclaim after sidecar kill (DESTRUCTIVE — maintenance window).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=../lab-harness-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lab-harness-lib.sh"

STREAM="${DLP_TAP_STREAM_NAME:-swg:dlp:tap:chunks}"
GROUP="${DLP_TAP_CONSUMER_GROUP:-dlp_tap_workers}"
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
LOG="${TIERB_LOG:-/tmp/swg-tierb-ha04.log}"

log() { echo "$*" | tee -a "$LOG"; }
result() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" | tee -a "${TIERB_RESULTS:-/tmp/swg-tierb-results.tsv}"; }

log "==> SWG-HA-04 DLP stream reclaim (DESTRUCTIVE)"
read -r -p "Kill ${SIDECAR} to test XREADGROUP reclaim? [y/N] " ans
[[ "${ans,,}" == "y" ]] || { result SKIP SWG-HA-04 "operator declined"; exit 2; }

log "Before — XINFO GROUPS:"
lab_redis_cli XINFO GROUPS "$STREAM" 2>&1 | tee -a "$LOG" || true
pending_before="$(lab_redis_cli XPENDING "$STREAM" "$GROUP" 2>/dev/null | head -1 || echo 0)"
log "XPENDING before: ${pending_before}"

docker kill "$SIDECAR" >/dev/null
sleep 10
docker start "$SIDECAR" >/dev/null
lab_wait_sidecar_health

pending_after="$(lab_redis_cli XPENDING "$STREAM" "$GROUP" 2>/dev/null | head -1 || echo 0)"
log "XPENDING after: ${pending_after}"

result MANUAL SWG-HA-04 "sidecar restarted; pending before=${pending_before} after=${pending_after} — verify reclaim in logs"
echo "PASS: SWG-HA-04 drill completed — verify dlp_tap_worker reclaimed pending entries"
