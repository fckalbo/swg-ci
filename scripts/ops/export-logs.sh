#!/usr/bin/env bash
# Export recent classification rows from MongoDB or a Loki query to JSON (compliance / offline review).
# Usage:
#   ./scripts/ops/export-logs.sh mongo [output.json]     # default: ./exports/mongo-requests-<ts>.json
#   ./scripts/ops/export-logs.sh loki [output.json]    # last 1h, {container=~".+"} — tune QUERY in-script
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
PROJECT="${COMPOSE_PROJECT_NAME:-$(basename "$ROOT")}"
COMPOSE=(docker compose -p "$PROJECT" -f docker-compose.yml --profile ha)
MODE="${1:-mongo}"
OUT="${2:-}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
EXPORT_DIR="$ROOT/exports"
mkdir -p "$EXPORT_DIR"

mongo_export() {
  local dest="${1:-$EXPORT_DIR/mongo-requests-$TS.json}"
  echo "Exporting MongoDB swg.requests (limit 20000) -> $dest"
  "${COMPOSE[@]}" exec -T mongodb mongosh swg --quiet --eval '
    const rows = db.requests.find().sort({_id:-1}).limit(20000).toArray();
    print(JSON.stringify(rows, null, 0));
  ' >"$dest"
  echo "Wrote $(wc -c <"$dest") bytes"
}

loki_export() {
  local dest="${1:-$EXPORT_DIR/loki-range-$TS.json}"
  local end=$(( $(date +%s) * 1000000000 ))
  local start=$(( end - 3600000000000 ))
  echo "Exporting Loki query_range (last 1h, max 5000 lines) -> $dest"
  local query='{container=~".+"}'
  curl -sS -G "${LOKI_URL:-http://127.0.0.1:3100}/loki/api/v1/query_range" \
    --data-urlencode "query=$query" \
    --data-urlencode "limit=5000" \
    --data-urlencode "start=${start}" \
    --data-urlencode "end=${end}" \
    -o "$dest"
  echo "Wrote $(wc -c <"$dest") bytes (raw Loki JSON)"
}

case "$MODE" in
  mongo) mongo_export "$OUT" ;;
  loki)  loki_export "$OUT" ;;
  *)
    echo "Usage: $0 mongo [file.json] | $0 loki [file.json]" >&2
    exit 2
    ;;
esac
