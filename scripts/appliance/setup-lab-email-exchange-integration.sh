#!/usr/bin/env bash
# Phase 2+3 lab setup: email ingester SMTP journal + license + smoke test.
# Run on the SWG appliance (192.168.122.78) from repo root.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
SWG_HOST="${SWG_HOST:-192.168.122.78}"
EXCHANGE_HOST="${EXCHANGE_HOST:-192.168.122.13}"
SMTP_PORT="${EMAIL_SMTP_HOST_PORT:-2525}"

if [[ ! -f config/jwt/private.pem ]]; then
  echo "==> Bootstrap JWT keys (missing config/jwt/private.pem)"
  mkdir -p config/jwt
  openssl genrsa -out config/jwt/private.pem 2048 2>/dev/null
  openssl rsa -in config/jwt/private.pem -pubout -out config/jwt/public.pem 2>/dev/null
  chmod 600 config/jwt/private.pem
fi

HA_COMPOSE="${HA_COMPOSE:-docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.lab-appliance.yml -f compose/archive/docker-compose.ha-data.yml -f compose/archive/docker-compose.email.yml --profile appliance --profile ha --profile ha-sp --profile ha-redundant --profile email}"

section() { echo ""; echo "==> $*"; }

mint_admin_token() {
  python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub lab-email-setup --tenant_id global --roles superadmin \
    2>/dev/null | tail -n1
}

section "Email ingester classify JWT"
chmod +x scripts/ops/ensure-email-ingester-token.sh
./scripts/ops/ensure-email-ingester-token.sh
export EMAIL_CLASSIFY_BEARER="$(tr -d '\n' < monitoring/prometheus/secrets/email_classify_bearer_token)"

section "Activate lab license (email_filtering)"
ADMIN_TOKEN="$(mint_admin_token)"
if [[ -n "${ADMIN_TOKEN}" ]]; then
  LIC_TOKEN="$(python3 scripts/identity/e2e_mint_license_token.py | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
  curl -sf -X PUT "${SIDECAR_URL}/admin/license/activate" \
    -H @"$(amastan_bearer_hdr "${ADMIN_TOKEN}")" \
    -H "Content-Type: application/json" \
    -d "{\"token\":\"${LIC_TOKEN}\"}" >/dev/null \
    && echo "license activated" || echo "WARN: license activate failed"
fi

section "Start email ingester with SMTP journal on :${SMTP_PORT}"
export EMAIL_SMTP_ENABLED=1
export EMAIL_SMTP_HOST_PORT="${SMTP_PORT}"
${HA_COMPOSE} build email-ingester 2>/dev/null || true
${HA_COMPOSE} up -d email-ingester

ING="$(docker ps --filter 'name=email-ingester' --format '{{.Names}}' | head -n1)"
if [[ -z "${ING}" ]]; then
  echo "FAIL: email-ingester container not running" >&2
  exit 1
fi
echo "ingester container: ${ING}"

section "Persist admin email config (Redis)"
if [[ -n "${ADMIN_TOKEN}" ]]; then
  curl -sf -X PUT "${SIDECAR_URL}/admin/email/config" \
    -H @"$(amastan_bearer_hdr "${ADMIN_TOKEN}")" \
    -H "Content-Type: application/json" \
    -d "$(python3 - <<PY
import json
print(json.dumps({
    "journal_host": "${SWG_HOST}",
    "journal_port": ${SMTP_PORT},
    "watch_dir": "/data/eml-inbox",
    "quarantine_dir": "/var/lib/ai-swg/quarantine",
    "smtp_enabled": True,
    "m365_tenant_id": "",
    "m365_endpoint": "https://graph.microsoft.com",
    "google_tenant_id": "",
    "google_endpoint": "https://www.googleapis.com",
}))
PY
)" >/dev/null && echo "admin email config saved" || echo "WARN: email config PUT failed"
fi

section "Phase 2 smoke — seed .eml samples"
chmod +x scripts/appliance/seed-lab-email-samples.sh
EMAIL_INGESTER_CONTAINER="${ING}" ./scripts/appliance/seed-lab-email-samples.sh

section "SMTP ingest self-test (localhost:${SMTP_PORT})"
python3 - <<'PY' "127.0.0.1" "${SMTP_PORT}"
import smtplib
import sys
from email.message import EmailMessage

host, port = sys.argv[1], int(sys.argv[2])
msg = EmailMessage()
msg["From"] = "smoke@swg.local"
msg["To"] = "journal@swg-journal.local"
msg["Subject"] = "SWG SMTP journal smoke"
msg["Message-ID"] = "<swg-smtp-smoke@swg.local>"
msg.set_content("Lab smoke test — visit https://example.com/swg-smoke today.")

with smtplib.SMTP(host, port, timeout=15) as smtp:
    smtp.send_message(msg)
print(f"SMTP smoke sent to {host}:{port}")
PY

echo "waiting for SMTP smoke delivery..."
for _ in $(seq 1 20); do
  if docker exec "${ING}" ls /data/eml-outbox 2>/dev/null | grep -q .; then
    echo "OK: eml-outbox has processed messages"
    break
  fi
  sleep 2
done

section "Exchange integration (run on exchangesrv as Domain Admin)"
PS1="${ROOT}/scripts/pilot/setup-exchange-journal-to-swg.ps1"
echo "  powershell -ExecutionPolicy Bypass -File \"${PS1}\""
echo "  (or copy from lab share: S:\\swg-project\\scripts\\pilot\\setup-exchange-journal-to-swg.ps1)"
echo ""
echo "After Exchange script:"
echo "  1. From Alice OWA, send Carol a message with https://example.com in the body"
echo "  2. On appliance: docker logs ${ING} --tail 30"
echo "  3. Admin UI → Email security (channel=email)"
echo ""
echo "SWG journal endpoint: ${SWG_HOST}:${SMTP_PORT}"
echo "Exchange server:      ${EXCHANGE_HOST}"
echo "setup-lab-email-exchange-integration: done"
