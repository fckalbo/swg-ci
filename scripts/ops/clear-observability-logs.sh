#!/usr/bin/env bash
# Free disk: clear Loki volume data + truncate Docker container json logs (lab safe).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

LOKI_VOLUME="${LOKI_VOLUME:-swg-project_loki-data}"
COMPOSE=(docker compose -p swg-project --profile ha)

echo "==> Disk before"
df -h / | tail -1
docker volume inspect "$LOKI_VOLUME" >/dev/null 2>&1 || { echo "Volume $LOKI_VOLUME not found" >&2; exit 1; }

BEFORE="$(docker run --rm -v "${LOKI_VOLUME}:/loki" alpine du -sh /loki 2>/dev/null | cut -f1 || echo '?')"
echo "==> Loki volume ${LOKI_VOLUME}: ${BEFORE}"

echo "==> Stopping Loki + Promtail (HA profile)"
"${COMPOSE[@]}" stop loki promtail 2>/dev/null || true
docker stop swg-loki-1 2>/dev/null || true

echo "==> Clearing Loki data in volume"
docker run --rm -v "${LOKI_VOLUME}:/loki" alpine sh -c 'rm -rf /loki/* /loki/.[!.]* 2>/dev/null; mkdir -p /loki/wal /loki/chunks /loki/index /loki/cache /loki/compactor'

echo "==> Truncating Docker container json logs (running + stopped)"
cleared=0
while IFS= read -r logpath; do
  [[ -f "$logpath" ]] || continue
  if truncate -s 0 "$logpath" 2>/dev/null; then
    cleared=$((cleared + 1))
  fi
done < <(docker ps -aq | xargs -r docker inspect -f '{{.LogPath}}' 2>/dev/null | grep -v '^$' || true)
echo "    truncated ${cleared} container log files"

echo "==> Starting Loki + Promtail"
"${COMPOSE[@]}" up -d loki promtail 2>/dev/null || true

AFTER="$(docker run --rm -v "${LOKI_VOLUME}:/loki" alpine du -sh /loki 2>/dev/null | cut -f1 || echo '?')"
echo "==> Loki volume after: ${AFTER}"
echo "==> Disk after"
df -h / | tail -1
echo "Done. Historical logs in Grafana/Loki are gone; new logs will accumulate again."
