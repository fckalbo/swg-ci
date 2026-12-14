#!/usr/bin/env bash
# Scoped pytest for plane isolation (desired schema, nft render, proxy deny, CLI).
# One-off container from live sidecar-a image — not the HA process, not full suite.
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
    sidecar/tests/test_plane_isolation.py \
    sidecar/tests/test_network_provisioning_api.py \
    sidecar/tests/test_policy_service.py::test_policy_plane_isolation_blocks_before_connect \
    sidecar/tests/test_policy_service.py::test_policy_ja3_block \
    sidecar/tests/test_swg_admin_mvp2.py \
    -q --tb=short -o addopts= -o cache_dir=/tmp/pytest-cache'

echo "==> host-agent isolation tests"
docker run --rm \
  -v "${ROOT}:/src:ro" \
  -w /src \
  -e PYTHONPATH=/src/host-agent \
  -e PYTHONDONTWRITEBYTECODE=1 \
  "${IMAGE}" \
  bash -c 'pip install -q pytest && python -m pytest \
    host-agent/tests/test_isolation_ops.py \
    host-agent/tests/test_models.py \
    -q --tb=short -o addopts= -o cache_dir=/tmp/pytest-cache'
