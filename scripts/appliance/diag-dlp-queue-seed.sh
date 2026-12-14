#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
echo "==> env FF_DLP_QUEUE"
docker exec swg-project-sidecar-a-1 printenv FF_DLP_QUEUE || true
docker exec swg-project-sidecar-a-1 python3 -c 'from app import config; print("config", getattr(config,"FF_DLP_QUEUE",None))'
echo "==> seed traceback"
docker logs --tail 80 swg-project-sidecar-a-1 2>&1 | tail -60
