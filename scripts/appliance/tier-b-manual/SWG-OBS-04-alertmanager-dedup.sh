#!/usr/bin/env bash
# SWG-OBS-04 — Alertmanager dedup drill (stop promtail briefly, inspect alerts).
set -euo pipefail

AM_URL="${ALERTMANAGER_URL:-http://127.0.0.1:9093}"
CONTAINER="${PROMTAIL_CONTAINER:-swg-project-promtail-1}"
WAIT_SEC="${ALERT_WAIT_SEC:-120}"
LOG="${TIERB_LOG:-/tmp/swg-tierb-obs04.log}"

log() { echo "$*" | tee -a "$LOG"; }
result() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" | tee -a "${TIERB_RESULTS:-/tmp/swg-tierb-results.tsv}"; }

log "==> SWG-OBS-04 Alertmanager dedup drill"
curl -sf "${AM_URL}/api/v2/status" | grep -q cluster || { result FAIL SWG-OBS-04 "Alertmanager API down"; exit 1; }

read -r -p "Stop ${CONTAINER} for ${WAIT_SEC}s to fire alerts? [y/N] " ans
[[ "${ans,,}" == "y" ]] || { result SKIP SWG-OBS-04 "operator declined"; exit 2; }

log "Stopping ${CONTAINER}..."
docker stop "$CONTAINER" >/dev/null
log "Waiting ${WAIT_SEC}s for alert pipeline..."
sleep "$WAIT_SEC"

alerts="$(curl -s "${AM_URL}/api/v2/alerts" 2>/dev/null || echo '[]')"
log "Active alerts (alertname):"
echo "$alerts" | python3 -c "import json,sys; d=json.load(sys.stdin); names=sorted({a.get('labels',{}).get('alertname','?') for a in d}); print('\n'.join(names) if names else '(none)')" | tee -a "$LOG"

docker start "$CONTAINER" >/dev/null
log "Restarted ${CONTAINER}"

count="$(echo "$alerts" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)"
if [[ "$count" -ge 1 ]]; then
  result MANUAL SWG-OBS-04 "Alerts fired (count=${count}) — verify grouped/deduped in AM UI, not duplicate pages"
  echo "PASS: SWG-OBS-04 drill completed — confirm dedup manually"
else
  result MANUAL SWG-OBS-04 "No alerts in API (rules may not fire on promtail stop) — check Prometheus/AM config"
  echo "WARN: SWG-OBS-04 no alerts observed"
fi
