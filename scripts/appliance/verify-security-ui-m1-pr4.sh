#!/usr/bin/env bash
# ForceCommand-safe: M1 PR4 smoke — admin scan/dns/intel APIs + /ready.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> GET /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready"; exit 1; }

TOKEN="$(
  python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub admin --tenant_id global --roles admin,auditor \
    --audience swg-admin-api \
    --private_key_path "${ROOT}/config/jwt/private.pem" 2>/dev/null || true
)"
[[ -n "${TOKEN}" ]] || { echo "FAIL: mint JWT"; exit 1; }
AUTH=(-H @"$(amastan_bearer_hdr "${TOKEN}")")

echo "==> GET /api/v1/admin/scan/status"
SCAN_ST="$(curl -sS http://127.0.0.1:8010/api/v1/admin/scan/status "${AUTH[@]}")"
echo "${SCAN_ST}"
echo "${SCAN_ST}" | grep -q 'scan_fail_mode\|ff_file_scan_enabled\|clamav_up' || {
  echo "FAIL: scan status shape"
  exit 1
}

echo "==> POST /api/v1/admin/scan/file (tiny clean)"
SCAN_R="$(curl -sS -X POST http://127.0.0.1:8010/api/v1/admin/scan/file \
  "${AUTH[@]}" \
  -H 'Content-Type: application/octet-stream' \
  -H 'X-Amastan-Filename: pr4-clean.txt' \
  --data-binary 'pr4-clean-bytes')"
echo "${SCAN_R}"
echo "${SCAN_R}" | grep -q '"verdict"' || { echo "FAIL: scan verdict"; exit 1; }

echo "==> GET /api/v1/admin/dns/status"
DNS_ST="$(curl -sS http://127.0.0.1:8010/api/v1/admin/dns/status "${AUTH[@]}")"
echo "${DNS_ST}"
echo "${DNS_ST}" | grep -q 'blocky_up\|ff_dns_blocking_enabled' || {
  echo "FAIL: dns status shape"
  exit 1
}

echo "==> GET /api/v1/intel/status"
INTEL_ST="$(curl -sS http://127.0.0.1:8010/api/v1/intel/status "${AUTH[@]}")"
echo "${INTEL_ST}"
echo "${INTEL_ST}" | grep -q 'ff_intel_enabled\|counts\|synced_at\|mirror' || {
  echo "FAIL: intel status shape"
  exit 1
}

echo "==> GET /api/v1/intel/refresh alias check (OPTIONS not required)"
# Ensure route is registered (405/401/200/503 all prove mount; 404 fails)
CODE="$(curl -sS -o /dev/null -w '%{http_code}' -X POST \
  'http://127.0.0.1:8010/api/v1/intel/refresh?airgap=true' "${AUTH[@]}" || true)"
echo "POST /api/v1/intel/refresh => ${CODE}"
[[ "${CODE}" != "404" ]] || { echo "FAIL: intel refresh v1 missing"; exit 1; }

echo "==> Admin UI static routes (nginx serves SPA on management IP)"
MGMT_IP="${SWG_MGMT_IP:-}"
if [[ -z "${MGMT_IP}" && -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  # shellcheck disable=SC1091
  set -a; source "${ROOT}/config/dynamic/appliance-lan-ip.env"; set +a
  MGMT_IP="${SWG_MGMT_IP:-}"
fi
MGMT_IP="${MGMT_IP:-192.168.122.78}"
UI_CODE="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 \
  "http://${MGMT_IP}:8080/security/antivirus" || true)"
echo "GET http://${MGMT_IP}:8080/security/antivirus => ${UI_CODE}"
[[ "${UI_CODE}" == "200" || "${UI_CODE}" == "304" ]] || {
  echo "FAIL: admin-ui SPA route (got ${UI_CODE})"
  exit 1
}

echo "==> /ready still 200"
READY2="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
[[ "${READY2}" == "200" ]] || { echo "FAIL: /ready after PR4"; exit 1; }

echo "verify-security-ui-m1-pr4: OK"
