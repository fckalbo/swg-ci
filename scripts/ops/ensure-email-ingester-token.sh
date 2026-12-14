#!/usr/bin/env bash
# Mint a long-lived JWT for the email ingester → sidecar /classify (audience swg-classify).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SECRETS_DIR="${ROOT}/monitoring/prometheus/secrets"
TOKEN_FILE="${SECRETS_DIR}/email_classify_bearer_token"
DAYS="${EMAIL_CLASSIFY_TOKEN_DAYS:-365}"
EXP_MINUTES=$(( DAYS * 24 * 60 ))

mkdir -p "${SECRETS_DIR}"
chmod 755 "${SECRETS_DIR}" 2>/dev/null || true

TOKEN="$(
  python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub email-ingester \
    --tenant_id global \
    --roles service \
    --audience swg-classify \
    --exp_minutes "${EXP_MINUTES}" 2>/dev/null | tail -n1
)"

if [[ -z "${TOKEN}" ]]; then
  echo "ensure-email-ingester-token: failed to mint JWT" >&2
  exit 1
fi

printf '%s\n' "${TOKEN}" > "${TOKEN_FILE}"
chmod 644 "${TOKEN_FILE}"
echo "ensure-email-ingester-token: wrote ${TOKEN_FILE} (${DAYS}d)"
