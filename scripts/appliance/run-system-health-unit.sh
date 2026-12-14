#!/usr/bin/env bash
# Scoped pytest for W2 — sidecar/tests/test_system_health.py only.
# Uses a one-off container from the live sidecar-a image (not the HA process).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"

echo "image=${IMAGE}"
docker run --rm \
  -v "${ROOT}:/src:ro" \
  -w /src \
  -e PYTHONPATH=/src \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e PROMETHEUS_MULTIPROC_DIR=/tmp/prom-multiproc \
  "${IMAGE}" \
  bash -c 'mkdir -p /tmp/prom-multiproc && pip install -q pytest pytest-asyncio && python -m pytest sidecar/tests/test_system_health.py -q --tb=short -o addopts='
