#!/usr/bin/env bash
# ForceCommand-safe: stop crash-looping sidecars, restore full app/m3 + config, start.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
M3_DIR="${ROOT}/sidecar/app/m3"

echo "==> stop sidecars"
for svc in "${SIDECARS[@]}"; do
  docker stop "swg-project-${svc}-1" >/dev/null 2>&1 || true
done

echo "==> docker cp full m3/ + config.py"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker cp "${M3_DIR}/." "${c}:/app/app/m3/"
  docker cp "${ROOT}/sidecar/app/config.py" "${c}:/app/app/config.py"
  echo "copied m3+config -> $c"
done

echo "==> start sidecars"
for svc in "${SIDECARS[@]}"; do
  docker start "swg-project-${svc}-1" >/dev/null
done

echo "==> wait /ready"
for i in $(seq 1 90); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready"; then
    echo "sidecar ready (${i})"
    exit 0
  fi
  sleep 1
done
echo "FAIL: sidecar /ready" >&2
docker logs --tail 50 swg-project-sidecar-a-1 >&2 || true
exit 1
