#!/usr/bin/env bash
# ForceCommand-safe: R27-C ZTNA Pomerium one HTTP app (ff_5) onto live sidecars.
# HTTP-only; Headscale later; not whole office network. No agent change.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/ztna/store.py
  app/ztna/routes.py
  app/ztna/pomerium_client.py
  app/ztna/config_render.py
  app/ztna/metrics.py
  app/ztna/__init__.py
)

echo "==> docker cp R27-C ztna modules"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" || { echo "skip $c"; continue; }
  docker exec "$c" mkdir -p /app/app/ztna
  for rel in "${FILES[@]}"; do
    [[ -f "${ROOT}/sidecar/${rel}" ]] || continue
    docker cp "${ROOT}/sidecar/${rel}" "${c}:/app/${rel}"
  done
  echo "copied -> $c"
done

for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" && docker restart "$c" >/dev/null || true
done

for i in $(seq 1 60); do
  curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && { echo "sidecar ready (${i})"; break; }
  sleep 1
done
curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || { echo "FAIL: sidecar not ready"; exit 1; }
echo "PASS apply-road27-ff5-ztna-one-app"
