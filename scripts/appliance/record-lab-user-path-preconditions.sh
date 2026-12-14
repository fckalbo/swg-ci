#!/usr/bin/env bash
# ForceCommand-safe: record HA stack health, FAIL_OPEN, live Pilot CA. Read-only.
# Does not flip env, deploy, re-enroll, or Confirm a CA.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

echo "STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "HOST=$(hostname) PWD=${ROOT}"

echo "==> docker ps (required dataplane)"
docker ps --format '{{.Names}}\t{{.Status}}\t{{.Ports}}' | grep -E 'haproxy|envoy-[ab]|sidecar-a|goblin' || true

echo "==> sidecar-a env (record only; not modified)"
SIDECAR_C="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
ML_DISABLED="$(docker exec "${SIDECAR_C}" printenv SWG_ML_DISABLED 2>/dev/null || echo '<unset>')"
FAIL_OPEN_ENV="$(docker exec "${SIDECAR_C}" printenv FAIL_OPEN 2>/dev/null || echo '<unset>')"
echo "FACT SWG_ML_DISABLED=${ML_DISABLED}"
echo "FACT FAIL_OPEN=${FAIL_OPEN_ENV}"

echo "==> GET http://127.0.0.1:8010/health"
curl -sS --max-time 10 -o /tmp/swg-user-path-health.json -w 'FACT health_http=%{http_code}\n' \
  http://127.0.0.1:8010/health || echo 'FACT health_http=000'
echo -n 'FACT health_body='
tr '\n' ' ' </tmp/swg-user-path-health.json 2>/dev/null | cut -c1-300
echo

echo "==> openssl x509 certs/ca.crt"
if [[ -f certs/ca.crt ]]; then
  echo -n 'FACT ca_subject='
  openssl x509 -in certs/ca.crt -noout -subject -nameopt RFC2253
  echo -n 'FACT ca_sha256='
  openssl x509 -in certs/ca.crt -noout -fingerprint -sha256
else
  echo 'FACT ca_subject=MISSING'
  echo 'FACT ca_sha256=MISSING'
fi

echo "==> leftover qa-block-*.test (list only)"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
ADMIN_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub "lab-user-path-pre" --tenant_id global --roles policy_editor,admin \
  --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1 || true)"
if [[ -n "${ADMIN_JWT}" ]]; then
  BL_BODY="$(curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    "${SIDECAR}/admin/blocklist?page=1&page_size=50&q=qa-block" || true)"
  echo "FACT leftover_qa_block_list=$(printf '%s' "${BL_BODY}" | tr '\n' ' ' | cut -c1-400)"
else
  echo "FACT leftover_qa_block_list=no_jwt"
fi

echo "==> GET /admin/rbi/sessions (active count)"
if [[ -n "${ADMIN_JWT}" ]]; then
  RBI_BODY="$(curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    "${SIDECAR}/admin/rbi/sessions" || true)"
  echo "FACT rbi_sessions=$(printf '%s' "${RBI_BODY}" | tr '\n' ' ' | cut -c1-400)"
fi
echo "PRECONDITIONS_DONE"
