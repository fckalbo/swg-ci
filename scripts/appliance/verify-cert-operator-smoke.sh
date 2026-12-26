#!/usr/bin/env bash
# Non-destructive certificate API smoke (no CA confirm / activate).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT=/home/swg/swg-project
cd "${ROOT}"

ADMIN_TOKEN="$(python3 scripts/identity/generate_jwt.py --sub cert-smoke --tenant_id global --roles admin 2>/dev/null | tail -n1)"
AUDITOR_TOKEN="$(python3 scripts/identity/generate_jwt.py --sub cert-smoke-aud --tenant_id global --roles auditor 2>/dev/null | tail -n1)"
# W10 A9 (B-124): CA rotation (start/confirm/abort) is superadmin only.
SUPER_TOKEN="$(python3 scripts/identity/generate_jwt.py --sub cert-smoke-super --tenant_id global --roles superadmin 2>/dev/null | tail -n1)"
AUTH_HDR="$(amastan_bearer_hdr "${ADMIN_TOKEN}")"
SUPER_HDR="$(amastan_bearer_hdr "${SUPER_TOKEN}")"
BASE=http://127.0.0.1:8010

echo "==> unit tests"
if [[ -x .venv/bin/pytest ]]; then
  PYTHONPATH=scripts/runtime:. .venv/bin/pytest \
    sidecar/tests/test_cert_operator_params.py \
    sidecar/tests/test_certmgmt_lifecycle.py \
    sidecar/tests/test_certificates_api.py \
    sidecar/tests/test_cert_rotation_lib.py \
    -q --tb=line -o addopts=
else
  echo "ERROR: .venv/bin/pytest missing" >&2
  exit 1
fi

echo "==> status (auditor)"
curl -sf "${BASE}/admin/certificates/status" -H @"$(amastan_bearer_hdr "${AUDITOR_TOKEN}")" >/dev/null

echo "==> auditor stage denied"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE}/admin/certificates/ca/rotate/start" \
  -H @"$(amastan_bearer_hdr "${AUDITOR_TOKEN}")" -H 'Content-Type: application/json' \
  -d '{"common_name":"Should Deny"}')
[[ "${code}" == "403" ]]

echo "==> admin stage denied (superadmin only; invalid body, so a broken gate stages nothing)"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE}/admin/certificates/ca/rotate/start" \
  -H @"$AUTH_HDR" -H 'Content-Type: application/json' -d '{"common_name":""}')
[[ "${code}" == "403" ]]

echo "==> empty CN rejected"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE}/admin/certificates/ca/rotate/start" \
  -H @"$SUPER_HDR" -H 'Content-Type: application/json' -d '{"common_name":""}')
[[ "${code}" == "422" || "${code}" == "400" ]]

echo "==> bad country rejected"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE}/admin/certificates/ca/rotate/start" \
  -H @"$SUPER_HDR" -H 'Content-Type: application/json' \
  -d '{"common_name":"Lab CA","country":"USA"}')
[[ "${code}" == "422" || "${code}" == "400" ]]

echo "CERT_OPERATOR_SMOKE_OK"
