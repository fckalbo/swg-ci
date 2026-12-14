#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
python3 ./scripts/ops/swg-admin.py show phish | tee /tmp/pr17d-phish-probe.json
docker exec swg-project-sidecar-a-1 ls -la /app/app/phish || true
docker exec swg-project-sidecar-a-1 python3 -c 'import asyncio; from app.phish import service; print(asyncio.run(service.get_status()))'
