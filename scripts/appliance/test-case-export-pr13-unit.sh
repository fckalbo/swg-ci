#!/usr/bin/env bash
# ForceCommand-safe: scoped pytest for PR13 case export.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
docker run --rm \
  -v "${ROOT}:/src:ro" \
  -w /src \
  -e PYTHONPATH=/src \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e PROMETHEUS_MULTIPROC_DIR=/tmp/prom-multiproc-pr13 \
  "${IMAGE}" \
  bash -c 'mkdir -p /tmp/prom-multiproc-pr13 && pip install -q pytest pytest-asyncio >/dev/null && python -m pytest \
    sidecar/tests/test_case_export_pr13.py \
    -q --tb=line -o addopts='

echo "test-case-export-pr13-unit: OK"
