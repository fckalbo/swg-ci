#!/usr/bin/env bash
# Verify Prometheus scrapes sidecar metrics, BFF dashboards, and optional email ingester.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"

OBS_BIND="${OBSERVABILITY_BIND:-127.0.0.1}"
PROM_URL="http://${OBS_BIND}:9090"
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
ALERT_URL="http://${OBS_BIND}:9093"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"

fail=0
ok() { printf '  OK  %s\n' "$1"; }
warn() { printf '  WARN %s\n' "$1"; }
die() { printf '  FAIL %s\n' "$1"; fail=1; }

echo "== Observability metrics verification =="

TOKEN_FILE="${ROOT}/monitoring/prometheus/secrets/sidecar_metrics_bearer_token"
if [[ -f "${TOKEN_FILE}" ]]; then
  ok "Prometheus scrape token present (${TOKEN_FILE})"
else
  die "Missing ${TOKEN_FILE} — run scripts/ops/ensure-prometheus-metrics-token.sh"
fi

if curl -sf "${PROM_URL}/-/healthy" >/dev/null 2>&1; then
  ok "Prometheus healthy (${PROM_URL})"
else
  die "Prometheus not reachable at ${PROM_URL}"
fi

if curl -sf "${ALERT_URL}/-/healthy" >/dev/null 2>&1; then
  ok "Alertmanager healthy (${ALERT_URL})"
else
  warn "Alertmanager not healthy at ${ALERT_URL} — check scripts/render-alertmanager-config.sh mount"
fi

sidecar_targets="$(
  curl -sf "${PROM_URL}/api/v1/targets" | python3 -c "
import json,sys
d=json.load(sys.stdin)
rows=[t for t in d['data']['activeTargets'] if t['labels'].get('job')=='sidecar']
print(len(rows))
for t in rows:
    inst=t['labels'].get('instance','?')
    print(f'{inst}\t{t[\"health\"]}\t{t.get(\"lastError\",\"\")[:80]}', file=sys.stderr)
" 2>/dev/null | head -n1
)" || sidecar_targets="0"
sidecar_targets="${sidecar_targets:-0}"

if [[ "${sidecar_targets}" -ge 4 ]]; then
  ok "Prometheus sidecar job has ${sidecar_targets} targets (expected 4)"
else
  warn "Prometheus sidecar job has ${sidecar_targets} targets (expected 4 after prometheus-ha reload)"
fi

up_sidecars="$(
  curl -sG --data-urlencode 'query=sum(up{job="sidecar"})' "${PROM_URL}/api/v1/query" \
    | python3 -c "import json,sys; r=json.load(sys.stdin)['data']['result']; print(r[0]['value'][1] if r else '0')" 2>/dev/null || echo 0
)"
if [[ "${up_sidecars}" != "0" ]]; then
  ok "Sidecar scrape targets up: ${up_sidecars}"
else
  die "All sidecar scrape targets down — check bearer token and METRICS_REQUIRE_AUTH"
fi

email_up="$(
  curl -sG --data-urlencode 'query=up{job="email-ingester"}' "${PROM_URL}/api/v1/query" \
    | python3 -c "import json,sys; r=json.load(sys.stdin)['data']['result']; print(r[0]['value'][1] if r else '')" 2>/dev/null || echo ''
)"
if [[ "${email_up}" == "1" ]]; then
  ok "Email ingester scrape target up"
elif [[ -n "${email_up}" && "${email_up}" == "0" ]]; then
  warn "Email ingester target down — start with --profile email"
else
  warn "Email ingester job not in Prometheus (optional — add --profile email)"
fi

metric_count="$(
  curl -sG --data-urlencode 'query=swg_verdicts_total' "${PROM_URL}/api/v1/query" \
    | python3 -c "import json,sys; print(len(json.load(sys.stdin)['data']['result']))" 2>/dev/null || echo 0
)"
if [[ "${metric_count}" -gt 0 ]]; then
  ok "swg_verdicts_total series present (${metric_count})"
else
  warn "swg_verdicts_total empty — generate proxy traffic if stack is idle"
fi

for dash in capacity-traffic email-filtering; do
  if [[ -f "${ROOT}/monitoring/grafana/dashboards/${dash}.json" ]]; then
    ok "Grafana dashboard JSON present (${dash})"
  else
    warn "Missing monitoring/grafana/dashboards/${dash}.json"
  fi
done

if curl -sf "${ADMIN_UI_CURL_ARGS[@]}" "${GRAFANA_URL}/api/health" | grep -q '"database"'; then
  ok "Grafana healthy (${GRAFANA_URL})"
else
  die "Grafana not reachable at ${GRAFANA_URL}"
fi

if curl -sf "${SIDECAR_URL}/health" >/dev/null 2>&1; then
  ok "Sidecar health (${SIDECAR_URL})"
  AUDITOR_TOKEN="$(
    python3 "${ROOT}/scripts/identity/generate_jwt.py" --sub obs-verify --tenant_id global --roles superadmin 2>/dev/null | tail -n1
  )" || AUDITOR_TOKEN=""
  if [[ -n "${AUDITOR_TOKEN}" ]]; then
    if curl -sf -H @"$(amastan_bearer_hdr "${AUDITOR_TOKEN}")" "${SIDECAR_URL}/api/dashboard/traffic-summary?hours=24" >/dev/null; then
      ok "BFF traffic-summary reachable"
    else
      warn "GET /api/dashboard/traffic-summary failed"
    fi
    if curl -sf -H @"$(amastan_bearer_hdr "${AUDITOR_TOKEN}")" "${SIDECAR_URL}/api/dashboard/email-summary?hours=24" >/dev/null; then
      ok "BFF email-summary reachable"
    else
      warn "GET /api/dashboard/email-summary failed"
    fi
  fi
else
  warn "Sidecar not reachable at ${SIDECAR_URL} (optional on remote checks)"
fi

if [[ "$fail" -ne 0 ]]; then
  echo "Observability metrics verification failed."
  exit 1
fi
echo "Observability metrics verification passed."
