#!/usr/bin/env bash
# Remove leftover single-profile redis-1 beside HA sentinel (W3).
# Compose appliance profile must not recreate it; this drops an existing container
# that `docker compose up` will not stop (restart: unless-stopped).
set -euo pipefail
docker stop swg-project-redis-1 >/dev/null 2>&1 || true
docker rm -f swg-project-redis-1 >/dev/null 2>&1 || true
echo "==> redis containers after leftover removal"
docker ps --format '{{.Names}} {{.Status}} {{.Image}}' | grep -i redis || true
if docker ps --format '{{.Names}}' | grep -qx swg-project-redis-1; then
  echo "ERROR: swg-project-redis-1 still present" >&2
  exit 1
fi
echo "OK: no swg-project-redis-1"
