#!/usr/bin/env bash
# Ensure Loki volume paths are writable (avoids crash loop on fresh or root-owned volumes).
set -euo pipefail

PROJECT="${COMPOSE_PROJECT_NAME:-swg-project}"
VOLUME="${LOKI_VOLUME:-${PROJECT}_loki-data}"

if ! docker volume inspect "$VOLUME" >/dev/null 2>&1; then
  echo "Loki volume $VOLUME not found (stack not started yet); skipping."
  exit 0
fi

docker run --rm -v "${VOLUME}:/loki" alpine:3.20 sh -c '
  mkdir -p /loki/index/uploader /loki/wal /loki/cache /loki/chunks /loki/compactor
  chmod -R 777 /loki
'
echo "Loki volume permissions OK: $VOLUME"
