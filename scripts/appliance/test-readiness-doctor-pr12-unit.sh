#!/usr/bin/env bash
# ForceCommand-safe: scoped pytest for PR12 Readiness Doctor.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
docker run --rm \
  -v "${ROOT}:/src:ro" \
  -w /src \
  -e PYTHONPATH=/src \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e PROMETHEUS_MULTIPROC_DIR=/tmp/prom-multiproc-pr12 \
  "${IMAGE}" \
  bash -c 'mkdir -p /tmp/prom-multiproc-pr12 && pip install -q pytest pytest-asyncio >/dev/null && python -m pytest \
    sidecar/tests/test_readiness_doctor_pr12.py \
    -q --tb=line -o addopts='

echo "test-readiness-doctor-pr12-unit: OK"
