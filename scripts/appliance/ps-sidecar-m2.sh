#!/usr/bin/env bash
# ForceCommand-safe: show sidecar/pomerium status + last logs.
set -euo pipefail
docker ps -a
echo '==== sidecar-a logs ===='
docker logs --tail 60 swg-project-sidecar-a-1 || true
echo '==== haproxy ports ===='
docker logs --tail 20 swg-project-haproxy-1 2>/dev/null || docker logs --tail 20 "$(docker ps -a --format '{{.Names}}' | grep -i haproxy | head -1)" || true
