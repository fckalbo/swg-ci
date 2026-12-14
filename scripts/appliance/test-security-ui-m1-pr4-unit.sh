#!/usr/bin/env bash
# ForceCommand-safe: scoped pytest in a one-off container (not the live HA process).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
echo "image=${IMAGE}"

docker run --rm \
  -v "${ROOT}:/src:ro" \
  -w /src \
  -e PYTHONPATH=/src \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e PROMETHEUS_MULTIPROC_DIR=/tmp/prom-multiproc-pr4 \
  "${IMAGE}" \
  bash -c 'mkdir -p /tmp/prom-multiproc-pr4 && pip install -q pytest pytest-asyncio && python -m pytest \
    sidecar/tests/test_scan_file.py \
    sidecar/tests/test_dns_block.py \
    -q --tb=line -o addopts='

echo "test-security-ui-m1-pr4-unit: OK"
