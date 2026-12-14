#!/usr/bin/env bash
# FF-006: hot-apply system-health extras into sidecar-a only. No full HA.
# Python is image-copied (not bind-mounted). docker cp + restart avoids
# rebuilding the sidecar image / losing new code on recreate-from-stale-image.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"

section() { printf '\n======== %s ========\n' "$1"; }

section "preflight sidecar-a"
docker ps | grep sidecar-a || true

section "copy Python into sidecar-a /app"
docker cp "${ROOT}/sidecar/app/metrics_api.py" "${SIDECAR}:/app/app/metrics_api.py"
docker cp "${ROOT}/sidecar/app/host_agent_client.py" "${SIDECAR}:/app/app/host_agent_client.py"

section "restart sidecar-a only"
docker restart "${SIDECAR}"

section "wait /health"
ok=0
for _ in $(seq 1 40); do
  if docker exec "${SIDECAR}" curl -sf http://127.0.0.1:8000/health >/dev/null; then
    ok=1
    break
  fi
  sleep 2
done
if [[ "${ok}" -ne 1 ]]; then
  echo "ERROR: sidecar-a /health did not recover" >&2
  docker logs --tail 80 "${SIDECAR}" || true
  exit 1
fi
echo "OK: sidecar-a /health"
