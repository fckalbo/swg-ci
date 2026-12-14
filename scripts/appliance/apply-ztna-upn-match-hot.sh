#!/usr/bin/env bash
# ForceCommand-safe: docker cp UPN match fix into live sidecars and restart.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
for c in a b c d; do
  name="swg-project-sidecar-${c}-1"
  docker cp "$ROOT/sidecar/app/access/resolve.py" "$name:/app/app/access/resolve.py"
  docker cp "$ROOT/sidecar/app/access/compile.py" "$name:/app/app/access/compile.py"
done
docker restart swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1
sleep 12
docker exec swg-project-sidecar-a-1 grep -n "_user_match_keys" /app/app/access/compile.py | head -3
echo HOTPATCH_DONE
