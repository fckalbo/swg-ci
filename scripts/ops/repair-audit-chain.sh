#!/usr/bin/env bash
# Recompute admin audit hashes via sidecar container (lab recovery).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CONTAINER="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
DRY=()
[[ "${1:-}" == "--dry-run" ]] && DRY=(--dry-run)

if ! docker ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
  echo "FAIL: sidecar container $CONTAINER not running" >&2
  exit 1
fi

docker cp "${ROOT}/scripts/ops/repair-audit-chain.py" "${CONTAINER}:/tmp/repair-audit-chain.py"
docker exec -e PYTHONPATH=/app "$CONTAINER" python3 /tmp/repair-audit-chain.py "${DRY[@]}"
