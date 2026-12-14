#!/usr/bin/env bash
# SWG-OBS-01 — Grafana / Tempo trace walk helper (generates traffic + prints next manual steps).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OBS_BIND="${OBSERVABILITY_BIND:-127.0.0.1}"
GRAFANA_URL="${GRAFANA_URL:-http://${OBS_BIND}:3001}"
TEMPO_URL="${TEMPO_URL:-http://${OBS_BIND}:3200}"
PROXY="${PROXY:-http://192.168.122.79:80}"
LOG="${TIERB_LOG:-/tmp/swg-tierb-obs01.log}"

log() { echo "$*" | tee -a "$LOG"; }
result() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" | tee -a "${TIERB_RESULTS:-/tmp/swg-tierb-results.tsv}"; }

log "==> SWG-OBS-01 Grafana trace walk"
curl -sf "${TEMPO_URL}/ready" >/dev/null || { result FAIL SWG-OBS-01 "Tempo not ready at ${TEMPO_URL}"; exit 1; }
curl -sf "${GRAFANA_URL}/api/health" >/dev/null || { result WARN SWG-OBS-01 "Grafana not at ${GRAFANA_URL} — tunnel or start monitoring profile"; }

log "Generating proxy traffic..."
code="$(curl -s -o /dev/null -w '%{http_code}' -x "$PROXY" --max-time 20 http://example.com/ || echo 000)"
log "example.com via proxy => http=${code}"

log ""
log "--- MANUAL (Grafana UI) ---"
log "1. Open Grafana: ${GRAFANA_URL} (SSH tunnel from workstation if needed: ssh -L 3001:127.0.0.1:3001 swg@192.168.122.79)"
log "2. Explore -> Tempo data source"
log "3. Search recent traces (last 15m) or paste trace ID from sidecar/envoy logs:"
log "   docker logs swg-project-sidecar-a-1 --tail 100 2>&1 | grep -i trace"
log "4. PASS if trace spans proxy+sidecar OR document single-hop gap"
log ""

result MANUAL SWG-OBS-01 "Traffic generated; complete Grafana Tempo walk — see ${LOG}"
echo "PASS: SWG-OBS-01 helper ok (manual Grafana step required)"
