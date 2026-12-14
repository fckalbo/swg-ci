#!/usr/bin/env bash
# Stop legacy swg-* containers that are not part of swg-project compose project.
set -euo pipefail

stop_if_running() {
  local name="$1"
  if docker ps -q -f "name=^${name}$" 2>/dev/null | grep -q .; then
    echo "==> Stopping ${name}"
    docker stop "$name" >/dev/null
  fi
}

legacy=(
  swg-sidecar-a-1 swg-milvus-1 swg-triton-1 swg-redis-1 swg-mongodb-1
  swg-keycloak-1 swg-etcd-1 swg-minio-1 swg-loki-1
)

for c in "${legacy[@]}"; do
  stop_if_running "$c"
done

echo "Done. Active pilot stack: docker compose -p swg-project ps"
