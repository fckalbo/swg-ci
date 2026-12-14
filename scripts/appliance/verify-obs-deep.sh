#!/usr/bin/env bash
# Observability deep checks (SWG-OBS-01 Tempo ready, OBS-04 Alertmanager API, OBS-05 Promtail).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OBS_BIND="${OBSERVABILITY_BIND:-127.0.0.1}"
TEMPO_URL="http://${OBS_BIND}:3200"
AM_URL="http://${OBS_BIND}:9093"
LOKI_URL="http://${OBS_BIND}:3100"

fail=0
ok() { echo "PASS: $1"; }
warn() { echo "WARN: $1"; fail=1; }

# SWG-OBS-01: Tempo ready (trace backend up; full trace ID walk is manual in Grafana).
if curl -sf "${TEMPO_URL}/ready" >/dev/null 2>&1 || curl -sf "${TEMPO_URL}/status/buildinfo" >/dev/null 2>&1; then
  ok "SWG-OBS-01 Tempo ready (${TEMPO_URL})"
else
  warn "SWG-OBS-01 Tempo not reachable at ${TEMPO_URL}"
fi

# SWG-OBS-04: Alertmanager API lists config (dedup behavior verified manually on fire).
if curl -sf "${AM_URL}/api/v2/status" | grep -q '"cluster"'; then
  ok "SWG-OBS-04 Alertmanager API up (${AM_URL})"
else
  warn "SWG-OBS-04 Alertmanager API check failed"
fi

# SWG-OBS-05: Promtail ready + Loki accepts queries.
if docker ps --format '{{.Names}}' | grep -q swg-project-promtail-1; then
  ok "SWG-OBS-05 Promtail container running"
else
  warn "SWG-OBS-05 Promtail container not running"
fi
if curl -sf "${LOKI_URL}/ready" >/dev/null 2>&1; then
  ok "SWG-OBS-02 Loki ready (${LOKI_URL})"
else
  warn "SWG-OBS-02 Loki not ready"
fi

# SWG-OBS-06 Mongo soak — not run in light harness.
echo "SKIP: SWG-OBS-06 Mongo retention soak (manual maintenance)"

[[ "$fail" -eq 0 ]] || exit 1
echo "PASS: verify-obs-deep.sh ok"
