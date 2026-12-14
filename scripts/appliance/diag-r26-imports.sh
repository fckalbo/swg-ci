#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
docker exec swg-project-sidecar-a-1 python3 -c 'from app.identity import team_rules; from app.runbooks import service; import yaml; print("imports_ok", len(service.load_catalog()))'
curl -sf -o /dev/null http://127.0.0.1:8010/ready && echo ready_ok
