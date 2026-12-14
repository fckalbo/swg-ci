#!/usr/bin/env bash
# ForceCommand-safe: copy PR28 m3 files + restart (no recreate). Recover crash-loop.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/config.py
  app/m3/__init__.py
  app/m3/packs.py
  app/m3/routes.py
)
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker ps -a --format '{{.Names}}' | grep -qx "$c" || continue
  docker exec "$c" mkdir -p /app/app/m3
  for rel in "${FILES[@]}"; do
    docker cp "${ROOT}/sidecar/${rel}" "${c}:/app/${rel}"
  done
  docker restart "$c" >/dev/null
  echo "patched+restarted $c"
done
for i in $(seq 1 90); do
  curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && { echo "ready (${i})"; exit 0; }
  sleep 1
done
echo "FAIL: not ready" >&2
exit 1
