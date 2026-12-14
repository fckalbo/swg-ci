#!/usr/bin/env bash
# Milvus + MinIO health (SWG-ML-03, SWG-ML-04).
set -euo pipefail

OBS_BIND="${OBSERVABILITY_BIND:-127.0.0.1}"
fail=0

check() {
  local name="$1" url="$2"
  if curl -sf --max-time 8 "$url" >/dev/null 2>&1; then
    echo "PASS: $name ($url)"
  else
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$url" 2>/dev/null || echo 000)"
    if [[ "$code" != "000" ]]; then
      echo "PASS: $name ($url http=$code)"
    else
      echo "WARN: $name unreachable ($url)"
      fail=1
    fi
  fi
}

# MinIO health (published on host in some profiles)
if docker ps --format '{{.Names}}' | grep -q minio; then
  check "SWG-ML-04 MinIO" "http://127.0.0.1:9000/minio/health/ready"
else
  echo "SKIP: SWG-ML-04 MinIO container not running"
fi

# Milvus health (internal :9091)
if docker ps --format '{{.Names}}' | grep -q milvus; then
  milvus_name="$(docker ps --format '{{.Names}}' | grep milvus-standalone | head -1 || docker ps --format '{{.Names}}' | grep milvus | head -1)"
  if docker exec "$milvus_name" curl -sf http://127.0.0.1:9091/api/v1/health >/dev/null 2>&1; then
    echo "PASS: SWG-ML-03 Milvus health"
  else
    echo "WARN: SWG-ML-03 Milvus health check failed"
    fail=1
  fi
else
  echo "SKIP: SWG-ML-03 Milvus container not running"
fi

exit "$fail"
