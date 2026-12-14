#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
python3 ./scripts/ops/swg-admin.py configure dlp queue seed --confirm --notes 'diag' | tee /tmp/seed-out.json || true
sleep 1
docker logs --tail 120 swg-project-sidecar-a-1 2>&1 | grep -E 'ERROR|Exception|seed|queue|Traceback|Error' | tail -40
