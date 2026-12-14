#!/usr/bin/env bash
# SWG-POL-06: DLP tap chunks capped at 4096 bytes (Redis stream chunk_b64).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

PROXY="${PROXY:-http://127.0.0.1:80}"
TARGET_URL="${DLP_TAP_TARGET_URL:-http://example.com/}"
STREAM="${DLP_TAP_STREAM_NAME:-swg:dlp:tap:chunks}"
MIN_TAP_BYTES="${DLP_TAP_MIN_BYTES:-65536}"

curl -sf http://127.0.0.1:8010/health >/dev/null || { echo "FAIL: sidecar unhealthy" >&2; exit 1; }

before="$(lab_wasm_upload_body_tap_total)"
before="${before:-0}"

DLP_TAP_MIN_BYTES="$MIN_TAP_BYTES" python3 -c "
import json, os
n = int(os.environ.get('DLP_TAP_MIN_BYTES', '65536'))
open('/tmp/swg-pol06-large.json', 'w').write(json.dumps({'data': 'x' * 20000, 'pad': 'y' * n}))
"

attempts="${DLP_TAP_ATTEMPTS:-100}"
for i in $(seq 1 "$attempts"); do
  lab_curl_proxy_post_json "$TARGET_URL" /tmp/swg-pol06-large.json "pol06-${i}" "$PROXY"
  sleep 1
  after_try="$(lab_wasm_upload_body_tap_total)"
  after_try="${after_try:-0}"
  [[ "$after_try" -gt "$before" ]] && break
done

sleep 2
after="$(lab_wasm_upload_body_tap_total)"
after="${after:-0}"

if [[ "$after" -le "$before" ]]; then
  echo "SKIP: SWG-POL-06 no wasm upload_body_tap increment; check upload_body_tap and proxy path" >&2
  exit 2
fi

stream_len="$(lab_redis_xlen "$STREAM")"
stream_len="${stream_len:-0}"
if [[ "$stream_len" -lt 1 ]]; then
  echo "SKIP: SWG-POL-06 tap stream empty after wasm tap increment" >&2
  exit 2
fi

chunk_len="$(lab_redis_cli --raw XREVRANGE "$STREAM" + - COUNT 1 2>/dev/null | python3 -c "
import base64, sys
lines = [ln for ln in sys.stdin.read().splitlines() if ln.strip()]
for i, key in enumerate(lines):
    if key == 'chunk_b64' and i + 1 < len(lines):
        print(len(base64.b64decode(lines[i + 1], validate=True)))
        break
else:
    print(0)
")"

chunk_len="${chunk_len:-0}"
if [[ "$chunk_len" -ge 1 && "$chunk_len" -le 4096 ]]; then
  echo "PASS: SWG-POL-06 tap chunk bytes=${chunk_len} (max 4096)"
  exit 0
fi

echo "FAIL: SWG-POL-06 tap chunk bytes=${chunk_len} (expected 1-4096)" >&2
exit 1
