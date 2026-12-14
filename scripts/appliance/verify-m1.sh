#!/usr/bin/env bash
# ForceCommand-safe: consolidated M1 smoke (PR1–PR5).
# Chains existing per-PR verifiers + CLI show verbs + honesty unit gates.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

echo "======== M1 verify: PR1 scan ========"
./scripts/appliance/verify-scan-m1-pr1.sh

echo "======== M1 verify: PR2 dns ========"
./scripts/appliance/verify-dns-m1-pr2.sh

echo "======== M1 verify: PR3 intel ========"
./scripts/appliance/verify-intel-m1-pr3.sh

echo "======== M1 verify: PR4 admin security APIs ========"
./scripts/appliance/verify-security-ui-m1-pr4.sh

echo "======== M1 verify: PR5 CLI show verbs ========"
export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
python3 ./scripts/ops/swg-admin.py show scan status
python3 ./scripts/ops/swg-admin.py show dns status
python3 ./scripts/ops/swg-admin.py show dns blocks
python3 ./scripts/ops/swg-admin.py show intel status

# Mutate without --confirm must fail (CLI raises ValueError → non-zero)
set +e
python3 ./scripts/ops/swg-admin.py configure dns block m1-no-confirm.invalid >/tmp/m1-dns-noconfirm.out 2>/tmp/m1-dns-noconfirm.err
RC=$?
set -e
if [[ "${RC}" -eq 0 ]]; then
  echo "FAIL: configure dns block without --confirm should error"
  exit 1
fi
grep -q -- '--confirm' /tmp/m1-dns-noconfirm.err /tmp/m1-dns-noconfirm.out || true
echo "OK: configure dns block without --confirm rejected (rc=${RC})"

echo "======== M1 verify: honesty unit gates (one-off container) ========"
IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
docker run --rm \
  -v "${ROOT}:/src:ro" \
  -w /src \
  -e PYTHONPATH=/src \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e PROMETHEUS_MULTIPROC_DIR=/tmp/prom-multiproc-m1 \
  "${IMAGE}" \
  bash -c 'mkdir -p /tmp/prom-multiproc-m1 && pip install -q pytest pytest-asyncio >/dev/null && python -m pytest \
    sidecar/tests/test_m1_honesty_gates.py \
    sidecar/tests/test_scan_compose_honesty.py \
    sidecar/tests/test_dns_compose_honesty.py \
    -q --tb=line -o addopts='

echo "======== verify-m1: ALL OK ========"
