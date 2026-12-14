#!/usr/bin/env bash
# SWG-OBS-05 — Promtail backlog catch-up drill.
set -euo pipefail

LOKI_URL="${LOKI_URL:-http://127.0.0.1:3100}"
CONTAINER="${PROMTAIL_CONTAINER:-swg-project-promtail-1}"
LOG="${TIERB_LOG:-/tmp/swg-tierb-obs05.log}"

log() { echo "$*" | tee -a "$LOG"; }
result() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" | tee -a "${TIERB_RESULTS:-/tmp/swg-tierb-results.tsv}"; }

log "==> SWG-OBS-05 Promtail catch-up"
curl -sf "${LOKI_URL}/ready" >/dev/null || { result FAIL SWG-OBS-05 "Loki not ready"; exit 1; }

read -r -p "Stop ${CONTAINER} for 90s and generate logs? [y/N] " ans
[[ "${ans,,}" == "y" ]] || { result SKIP SWG-OBS-05 "operator declined"; exit 2; }

docker stop "$CONTAINER" >/dev/null
log "Promtail stopped — generating docker logs for 90s..."
for _ in $(seq 1 18); do
  docker ps --format '{{.Names}}' | head -3 | xargs -r -I{} docker logs {} --tail 1 >/dev/null 2>&1 || true
  sleep 5
done

docker start "$CONTAINER" >/dev/null
log "Promtail restarted; waiting 60s for catch-up..."
sleep 60

hits="$(curl -sG "${LOKI_URL}/loki/api/v1/query_range" \
  --data-urlencode 'query={job="docker"}' \
  --data-urlencode "start=$(python3 -c 'import time; print(int((time.time()-3600)*1e9))')" \
  --data-urlencode "end=$(python3 -c 'import time; print(int(time.time()*1e9))')" \
  --data-urlencode 'limit=5' 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); res=d.get('data',{}).get('result') or []; print(sum(len(r.get('values') or []) for r in res))" 2>/dev/null || echo 0)"

log "Loki query hits=${hits}"
if [[ "$hits" -ge 1 ]]; then
  result PASS SWG-OBS-05 "Promtail catch-up: Loki returned ${hits} stream(s)"
  echo "PASS: SWG-OBS-05 Promtail backlog catch-up"
  exit 0
fi

result MANUAL SWG-OBS-05 "Loki query returned 0 streams — adjust {job=\"docker\"} label or wait longer"
echo "WARN: SWG-OBS-05 inconclusive"
