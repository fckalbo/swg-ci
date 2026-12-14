#!/usr/bin/env bash
set -euo pipefail
docker exec swg-project-sidecar-a-1 sh -c 'pwd; ls /app | head; ls /swg-repo/sidecar 2>/dev/null | head; python -c "import sys; print(sys.path[:5])"'
