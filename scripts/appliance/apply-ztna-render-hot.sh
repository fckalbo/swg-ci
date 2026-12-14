#!/usr/bin/env bash
# ForceCommand-safe: docker-cp ztna config_render.py into live sidecar containers.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
for c in $(docker ps --format '{{.Names}}' | grep -E 'sidecar' | head -8); do
  if docker exec "$c" test -d /app/app/ztna 2>/dev/null; then
    docker cp sidecar/app/ztna/config_render.py "$c:/app/app/ztna/config_render.py" && echo "cp $c"
  fi
done
echo "apply-ztna-render-hot: OK"
