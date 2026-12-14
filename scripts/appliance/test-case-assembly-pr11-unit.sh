#!/usr/bin/env bash
# ForceCommand-safe: scoped pytest for PR11 Case Assembly v1.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
docker run --rm \
  -v "${ROOT}:/src:ro" \
  -w /src \
  -e PYTHONPATH=/src \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e PROMETHEUS_MULTIPROC_DIR=/tmp/prom-multiproc-pr11 \
  "${IMAGE}" \
  bash -c 'mkdir -p /tmp/prom-multiproc-pr11 && pip install -q pytest pytest-asyncio >/dev/null && python -m pytest \
    sidecar/tests/test_case_assembly_pr11.py \
    sidecar/tests/test_correlation_m2.py \
    -q --tb=line -o addopts='

echo "test-case-assembly-pr11-unit: OK"
