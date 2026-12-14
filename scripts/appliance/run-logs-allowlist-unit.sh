#!/usr/bin/env bash
# Scoped pytest for Logs allowlist (not full suite, not vs live HA).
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
    sidecar/tests/test_logs_api.py::test_logs_query_rejects_unknown_service \
    sidecar/tests/test_logs_api.py::test_logs_query_ok \
    sidecar/tests/test_logs_api.py::test_default_allowlist_includes_ha_promtail_labels \
    sidecar/tests/test_logs_api.py::test_logs_services_includes_ha_sidecar_replicas \
    sidecar/tests/test_logs_api.py::test_logs_query_rejects_ui_placeholder_aliases \
    sidecar/tests/test_logs_api.py::test_logs_services_filters_admingoblin_from_allowlist_env \
    sidecar/tests/test_logs_api.py::test_logs_services_allowlist_only_even_if_discovery_enabled \
    -q --tb=short --noconftest -o addopts= -p no:cov'
