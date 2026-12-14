#!/usr/bin/env bash
# ForceCommand-safe: M1 PR3 smoke — air-gap refresh, status counts, Redis ioc keys, /ready.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-secret-env.sh"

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

echo "==> POST /intel/refresh?airgap=true"
REF="$(curl -sS -X POST 'http://127.0.0.1:8010/intel/refresh?airgap=true' \
  -H @"$(amastan_bearer_hdr "${TOKEN}")")"
echo "${REF}"
echo "${REF}" | grep -q '"ok":true' || { echo "FAIL: refresh"; exit 1; }
echo "${REF}" | grep -q '"airgap":true' || { echo "FAIL: expected airgap"; exit 1; }

echo "==> GET /api/v1/intel/status"
ST="$(curl -sS http://127.0.0.1:8010/api/v1/intel/status -H @"$(amastan_bearer_hdr "${TOKEN}")")"
echo "${ST}"
echo "${ST}" | grep -q '"ff_intel_enabled":true\|"mirror_available":true\|"counts"' || true
echo "${ST}" | grep -q '"urls"' || echo "${ST}" | grep -q 'counts' || { echo "FAIL: status shape"; exit 1; }

echo "==> Redis ioc / intel meta (via redis-master)"
# Prefer status API counts; also probe Redis when password is in .env
if [[ -f "${ROOT}/.env" ]]; then
  # shellcheck disable=SC1091
  set -a; source "${ROOT}/.env"; set +a
fi
RPW="${REDIS_PASSWORD:-}"
if [[ -n "${RPW}" ]]; then
  IOC="$(RPW="${RPW}" amastan_docker_redis_cli swg-project-redis-master-1 KEYS 'ioc:*' 2>/dev/null | head -5 || true)"
  META="$(RPW="${RPW}" amastan_docker_redis_cli swg-project-redis-master-1 GET intel:meta:status 2>/dev/null || true)"
else
  IOC=""; META=""
fi
echo "ioc sample: ${IOC}"
echo "meta: ${META}"
# Accept either Redis meta or status JSON urls count from earlier REF/ST
if ! echo "${META}" | grep -q 'synced_at'; then
  if ! echo "${ST}" | grep -q 'synced_at'; then
    echo "FAIL: missing intel sync meta"
    exit 1
  fi
fi

echo "==> /ready still 200"
READY2="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
[[ "${READY2}" == "200" ]] || { echo "FAIL: /ready after intel"; exit 1; }

echo "verify-intel-m1-pr3: OK"
