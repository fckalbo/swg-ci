#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
echo "==> curl ready"
curl -sv "http://127.0.0.1:8010/ready" 2>&1 | tail -20 || true
echo "==> docker ps sidecars"
docker ps -a --filter name=sidecar --format '{{.Names}} {{.Status}}' || true
for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
  echo "==> logs $c (tail)"
  docker logs --tail 40 "$c" 2>&1 || true
done
