#!/usr/bin/env bash
# SWG-POL-07: Large/chunked upload uses Wasm fast classify path (metadata-only, no body pause).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROXY="${PROXY:-http://127.0.0.1:80}"
TARGET_URL="${UPLOAD_FAST_PATH_URL:-http://93.184.216.34/}"
STATS_URL="${ENVOY_STATS_URL:-http://127.0.0.1:9901/stats/prometheus}"
MIN_BYTES="${UPLOAD_FAST_PATH_MIN_BYTES:-65536}"

STATS_B_URL="${ENVOY_B_STATS_URL:-http://127.0.0.1:9902/stats/prometheus}"

read_fast_path_metric() {
  local a b
  a="$(curl -s "$STATS_URL" 2>/dev/null | awk '/^swg_wasm_upload_fast_path_total/ {print $2; exit}' || true)"
  b="$(curl -s "$STATS_B_URL" 2>/dev/null | awk '/^swg_wasm_upload_fast_path_total/ {print $2; exit}' || true)"
  echo $(( ${a:-0} + ${b:-0} ))
}

metric_before="$(read_fast_path_metric)"

python3 -c "
import json, os
n = int(os.environ.get('MIN_BYTES', '65536'))
open('/tmp/swg-pol07-large.json', 'w').write(json.dumps({'fast_path': True, 'pad': 'z' * n}))
" MIN_BYTES="$MIN_BYTES"

code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 45 -x "$PROXY" -X POST \
  -H "Host: swg-pol07-$(date +%s%N)-${RANDOM}.tap.test" \
  -H "Content-Type: application/json" \
  -d @/tmp/swg-pol07-large.json \
  "$TARGET_URL" || echo 000)"

for _ in 1 2; do
  curl -s -o /dev/null --max-time 45 -x "$PROXY" -X POST \
    -H "Host: swg-pol07-$(date +%s%N)-${RANDOM}.tap.test" \
    -H "Content-Type: application/json" \
    -d @/tmp/swg-pol07-large.json \
    "$TARGET_URL" >/dev/null || true
done

sleep 2
metric_after="$(read_fast_path_metric)"

if [[ "$metric_after" -gt "$metric_before" ]] && [[ "$code" != "403" && "$code" != "000" ]]; then
  echo "PASS: SWG-POL-07 upload fast path metric ${metric_before}->${metric_after} http=${code}"
  exit 0
fi

echo "FAIL: SWG-POL-07 fast path metric ${metric_before}->${metric_after} http=${code}" >&2
exit 1
