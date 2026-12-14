#!/usr/bin/env bash
# Verify sidecar /metrics export with auth (SWG-MGT-11).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
TOKEN_FILE="${PROMETHEUS_METRICS_TOKEN_FILE:-$ROOT/monitoring/prometheus/secrets/sidecar_metrics_bearer_token}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"

if [[ ! -f "$TOKEN_FILE" ]]; then
  "${ROOT}/scripts/ops/ensure-prometheus-metrics-token.sh"
fi

TOKEN="$(tr -d '\n' < "$TOKEN_FILE")"
if [[ -z "$TOKEN" ]]; then
  echo "FAIL: empty metrics token at $TOKEN_FILE" >&2
  exit 1
fi

unauth="$(curl -s -o /dev/null -w '%{http_code}' "${SIDECAR_URL}/metrics" 2>/dev/null || echo 0)"
if [[ "$unauth" != "401" && "$unauth" != "403" ]]; then
  echo "WARN: unauthenticated /metrics returned $unauth (expected 401/403)"
fi

body="$(curl -fsS "${SIDECAR_URL}/metrics" -H @"$(amastan_bearer_hdr "${TOKEN}")")"
if echo "$body" | grep -qE '^# HELP |^swg_'; then
  echo "PASS: /metrics OpenMetrics with bearer auth"
  exit 0
fi

echo "FAIL: /metrics missing Prometheus exposition" >&2
exit 1
