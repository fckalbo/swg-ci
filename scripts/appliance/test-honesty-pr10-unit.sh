#!/usr/bin/env bash
# ForceCommand-safe: scoped pytest for PR10 honesty gates (one-off container).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
docker run --rm \
  -v "${ROOT}:/src:ro" \
  -w /src \
  -e PYTHONPATH=/src \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e PROMETHEUS_MULTIPROC_DIR=/tmp/prom-multiproc-pr10 \
  "${IMAGE}" \
  bash -c 'mkdir -p /tmp/prom-multiproc-pr10 && pip install -q pytest pytest-asyncio >/dev/null && python -m pytest \
    sidecar/tests/test_pr10_honesty_gates.py \
    -q --tb=line -o addopts='

echo "test-honesty-pr10-unit: OK"
