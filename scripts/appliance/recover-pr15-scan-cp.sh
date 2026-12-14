#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
for svc in sidecar-a sidecar-b sidecar-c sidecar-d; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" || continue
  docker cp "${ROOT}/sidecar/app/scan/." "${c}:/app/app/scan/"
  docker restart "$c" >/dev/null
  echo "copied+restart $c"
done
for i in $(seq 1 40); do
  curl -sf -o /dev/null http://127.0.0.1:8010/ready && echo ready && break
  sleep 1
done
