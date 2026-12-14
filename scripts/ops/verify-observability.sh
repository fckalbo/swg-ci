#!/usr/bin/env bash
# Verify Prometheus → Alertmanager, Grafana health, and executive dashboard JSON.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"

OBS_BIND="${OBSERVABILITY_BIND:-127.0.0.1}"
PROM_URL="http://${OBS_BIND}:9090"
AM_URL="http://${OBS_BIND}:9093"
# Operator path is Admin UI /grafana/. Direct :3001 is a leftover bind, not the gate.
MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
ADMIN_UI_SCHEME="$(amastan_admin_ui_scheme)"
ADMIN_UI_PORT=8080
ADMIN_UI_CURL_ARGS=()
if [[ "${ADMIN_UI_SCHEME}" == "https" ]]; then
  ADMIN_UI_PORT=8443
  [[ -r "${ROOT}/certs/ca.crt" ]] || { echo "ERROR: Pilot CA missing: ${ROOT}/certs/ca.crt" >&2; exit 2; }
  ADMIN_UI_CURL_ARGS=(--cacert "${ROOT}/certs/ca.crt")
fi
GRAFANA_URL="${GRAFANA_URL:-${ADMIN_UI_SCHEME}://${MGMT_IP}:${ADMIN_UI_PORT}/grafana}"

fail=0
ok() { printf '  OK  %s\n' "$1"; }
warn() { printf '  WARN %s\n' "$1"; }
die() { printf '  FAIL %s\n' "$1"; fail=1; }

echo "== Observability verification =="

if curl -sf "${AM_URL}/-/healthy" >/dev/null 2>&1; then
  ok "Alertmanager healthy (${AM_URL})"
else
  die "Alertmanager not reachable at ${AM_URL} (start with --profile ha or single)"
fi

if curl -sf "${PROM_URL}/-/healthy" >/dev/null 2>&1; then
  ok "Prometheus healthy (${PROM_URL})"
  if curl -sf "${PROM_URL}/api/v1/alertmanagers" | grep -q '"activeAlertmanagers"'; then
    if curl -sf "${PROM_URL}/api/v1/alertmanagers" | grep -q '9093'; then
      ok "Prometheus sees Alertmanager on :9093"
    else
      warn "Prometheus up but no alertmanager:9093 in active targets (may be empty until first scrape)"
    fi
  fi
else
  die "Prometheus not reachable at ${PROM_URL}"
fi

if curl -sf "${ADMIN_UI_CURL_ARGS[@]}" "${GRAFANA_URL}/api/health" | grep -q '"database"'; then
  ok "Grafana healthy (${GRAFANA_URL})"
else
  die "Grafana not reachable at ${GRAFANA_URL}"
fi

EXEC_JSON="${ROOT}/monitoring/grafana/dashboards/executive-overview.json"
if [ -f "$EXEC_JSON" ] && grep -q '"uid": "swg-executive-overview"' "$EXEC_JSON"; then
  ok "Executive dashboard UID swg-executive-overview present"
else
  die "executive-overview.json missing or wrong UID"
fi

for pid in 1 2 3 4; do
  url="${GRAFANA_URL}/d-solo/swg-executive-overview/swg-executive-overview?orgId=1&panelId=${pid}&theme=dark&kiosk"
  code="$(curl -sL "${ADMIN_UI_CURL_ARGS[@]}" -o /dev/null -w '%{http_code}' "$url" || true)"
  if [ "$code" = "200" ]; then
    ok "Grafana solo panel ${pid} HTTP 200"
  else
    warn "Grafana solo panel ${pid} returned HTTP ${code} (check GF_AUTH_ANONYMOUS_ENABLED and dashboard UID)"
  fi
done

TEMPO_URL="http://${OBS_BIND}:3200"
if curl -sf "${TEMPO_URL}/ready" >/dev/null 2>&1; then
  ok "Tempo ready (${TEMPO_URL})"
else
  if curl -sf "${TEMPO_URL}/status" >/dev/null 2>&1; then
    ok "Tempo status reachable (${TEMPO_URL})"
  else
    warn "Tempo not reachable at ${TEMPO_URL} (SWG-OBS-01 manual trace check still needed)"
  fi
fi

LOKI_URL="http://${OBS_BIND}:3100"
LOKI_CONTAINER="${LOKI_CONTAINER:-swg-project-loki-1}"
if curl -sf "${LOKI_URL}/ready" >/dev/null 2>&1; then
  ok "Loki ready (${LOKI_URL})"
elif docker exec "${LOKI_CONTAINER}" wget -qO- http://127.0.0.1:3100/ready >/dev/null 2>&1; then
  # Loki is not published on the host (compose network only); check it where it listens.
  ok "Loki ready (in ${LOKI_CONTAINER}, compose network only)"
else
  warn "Loki not reachable at ${LOKI_URL}"
fi

if curl -sf "${PROM_URL}/api/v1/targets" | grep -q '"health":"up"'; then
  up_count="$(curl -sf "${PROM_URL}/api/v1/targets" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sum(1 for t in d.get("data",{}).get("activeTargets",[]) if t.get("health")=="up"))' 2>/dev/null || echo 0)"
  ok "Prometheus active targets up: ${up_count}"
else
  warn "Prometheus targets API unavailable"
fi

if [ "$fail" -ne 0 ]; then
  echo "Observability verification failed."
  exit 1
fi
echo "Observability verification passed."
