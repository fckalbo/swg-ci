#!/usr/bin/env bash
# Mint a long-lived JWT for the Prometheus sidecar /metrics scrape (METRICS_REQUIRE_AUTH=true).
# Its own audience (swg-metrics), not the console one: a console JWT is bound to a console
# account and the sidecar refuses one without (sidecar/app/metrics_scrape_auth.py).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SECRETS_DIR="${ROOT}/monitoring/prometheus/secrets"
TOKEN_FILE="${SECRETS_DIR}/sidecar_metrics_bearer_token"
PRIVATE_KEY="${JWT_PRIVATE_KEY_PATH:-${ROOT}/config/jwt/private.pem}"
EXP_DAYS="${PROMETHEUS_METRICS_TOKEN_DAYS:-365}"

mkdir -p "${SECRETS_DIR}"
chmod 755 "${SECRETS_DIR}"

if [[ ! -f "${PRIVATE_KEY}" ]]; then
  echo "ensure-prometheus-metrics-token: missing private key at ${PRIVATE_KEY}" >&2
  exit 1
fi

EXP_MINUTES=$((EXP_DAYS * 24 * 60))
TOKEN="$(
  python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub prometheus-scrape \
    --tenant_id global \
    --roles service \
    --audience swg-metrics \
    --exp_minutes "${EXP_MINUTES}" \
    --private_key_path "${PRIVATE_KEY}" 2>/dev/null | tail -n1
)"

if [[ -z "${TOKEN}" || "${TOKEN}" != eyJ* ]]; then
  echo "ensure-prometheus-metrics-token: failed to mint JWT" >&2
  exit 1
fi

printf '%s' "${TOKEN}" > "${TOKEN_FILE}"
chmod 644 "${TOKEN_FILE}"
echo "ensure-prometheus-metrics-token: wrote ${TOKEN_FILE} (exp ~${EXP_DAYS}d)"
