#!/usr/bin/env bash
# ForceCommand-safe: scoped pytest for system-health optional sensors.
# Use a throwaway container (clean Prometheus registry) with a single package
# layout: PYTHONPATH=sidecar so imports resolve as app.* only.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

C="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
IMAGE="$(docker inspect -f '{{.Config.Image}}' "$C")"
NET="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{printf "%s\n" $k}}{{end}}' "$C" | head -n1)"

docker run --rm \
  --network "${NET}" \
  -v "${ROOT}:/swg-repo:ro" \
  -w /tmp \
  -e HOME=/tmp \
  -e PYTHONPATH=/swg-repo/sidecar \
  -e PYTEST_ADDOPTS= \
  -e PROMETHEUS_MULTIPROC_DIR= \
  "${IMAGE}" \
  sh -c 'unset PROMETHEUS_MULTIPROC_DIR; mkdir -p /tmp/pytest-cache &&
    python -m pip install --user -q pytest pytest-asyncio &&
    export PATH="$HOME/.local/bin:$PATH" &&
    python -m pytest --noconftest -o addopts= -o cache_dir=/tmp/pytest-cache \
      /swg-repo/sidecar/tests/test_system_health.py -q --tb=short'

echo "test-system-health-unit: OK"
