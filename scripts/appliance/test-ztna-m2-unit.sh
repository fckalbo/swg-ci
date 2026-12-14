#!/usr/bin/env bash
# ForceCommand-safe: scoped pytest for M2 PR8 ZTNA (one-off container).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
docker run --rm \
  -v "${ROOT}:/src:ro" \
  -w /src \
  -e PYTHONPATH=/src \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e PROMETHEUS_MULTIPROC_DIR=/tmp/prom-multiproc-ztna \
  "${IMAGE}" \
  bash -c 'mkdir -p /tmp/prom-multiproc-ztna && pip install -q pytest pytest-asyncio >/dev/null && python -m pytest \
    sidecar/tests/test_ztna_m2.py \
    sidecar/tests/test_m1_honesty_gates.py::test_pomerium_never_publishes_on_0_0_0_0 \
    sidecar/tests/test_m1_honesty_gates.py::test_ztna_demo_app_never_publishes_ports \
    sidecar/tests/test_m1_honesty_gates.py::test_compose_never_enables_headscale_in_m2 \
    sidecar/tests/test_m1_honesty_gates.py::test_cli_ztna_mutate_requires_confirm \
    -q --tb=line -o addopts='

echo "test-ztna-m2-unit: OK"
