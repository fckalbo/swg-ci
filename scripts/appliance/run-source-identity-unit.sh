#!/usr/bin/env bash
# Scoped pytest for traffic source identity (not full suite, not vs live HA).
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
  bash -c 'mkdir -p /tmp/prom-multiproc && pip install -q pytest pytest-asyncio && python -m pytest \
    sidecar/tests/test_source_identity.py \
    sidecar/tests/test_pilot_license_gates.py \
    sidecar/tests/test_pilot_token_gen.py \
    sidecar/tests/test_pilot_endpoints.py \
    sidecar/tests/test_metrics_search_tracing.py::test_traffic_search_filter \
    sidecar/tests/test_metrics_search_tracing.py::test_dashboard_traffic_requests \
    sidecar/tests/test_metrics_search_tracing.py::test_traffic_item_hides_service_sub_and_formats_source \
    -q --tb=short --noconftest -o addopts= -p no:cov'
