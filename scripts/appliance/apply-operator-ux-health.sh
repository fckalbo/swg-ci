#!/usr/bin/env bash
# ForceCommand-safe: push system-health + One Story hydrate fixes into live sidecars.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

copy_py() {
  local src="$1" dest="$2"
  [ -f "$src" ] || { echo "missing $src"; exit 1; }
  for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
    if docker ps --format '{{.Names}}' | grep -qx "$c"; then
      docker cp "$src" "${c}:${dest}"
      echo "  OK  ${c} ← $(basename "$src")"
    fi
  done
}

copy_py "${ROOT}/sidecar/app/metrics_api.py" /app/app/metrics_api.py
copy_py "${ROOT}/sidecar/app/correlation/hydrate.py" /app/app/correlation/hydrate.py

for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
  if docker ps --format '{{.Names}}' | grep -qx "$c"; then
    docker restart "$c" >/dev/null
    echo "  OK  ${c} restart"
  fi
done

echo "==> wait /ready"
for _ in $(seq 1 30); do
  if curl -sf -o /dev/null http://127.0.0.1:8010/ready; then
    echo "  OK  /ready"
    exit 0
  fi
  sleep 2
done
echo "  FAIL /ready after bounce"
exit 1
