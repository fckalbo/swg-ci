#!/usr/bin/env bash
# ForceCommand-safe: PR30 DNS honesty status fields onto sidecars.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
for svc in sidecar-a sidecar-b sidecar-c sidecar-d; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" || continue
  docker cp "${ROOT}/sidecar/app/dns/admin_routes.py" "${c}:/app/app/dns/admin_routes.py"
  docker cp "${ROOT}/sidecar/app/dns/store.py" "${c}:/app/app/dns/store.py"
  docker restart "$c" >/dev/null || true
  echo "patched $c"
done
for i in $(seq 1 60); do
  curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && { echo "ready"; exit 0; }
  sleep 1
done
exit 1
