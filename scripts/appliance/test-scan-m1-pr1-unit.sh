#!/usr/bin/env bash
# ForceCommand-safe: scoped pytest for M1 PR1 scan module inside sidecar-a.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

# Copy latest tests into the running image workdir if bind-mounted differently.
# Sidecar image has code under /app; tests may live in repo mount /swg-repo.
docker exec swg-project-sidecar-a-1 \
  python -m pytest \
  /swg-repo/sidecar/tests/test_scan_file.py \
  /swg-repo/sidecar/tests/test_scan_compose_honesty.py \
  -q --tb=line

echo "test-scan-m1-pr1-unit: OK"
