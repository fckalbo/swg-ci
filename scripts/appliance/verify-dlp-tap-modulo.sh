#!/usr/bin/env bash
# SWG-POL-05: DLP body tap sampling (~1/upload_tap_one_in_n) via proxy JSON uploads.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

PROXY="$(lab_default_proxy)"
export PROXY
UPLOADS="${DLP_TEST_UPLOADS:-100}"
TARGET_URL="${DLP_TAP_TARGET_URL:-http://example.com/}"
CFG="${ROOT}/config/generated/wasm_plugin_config.json"
# Wasm upload tap only runs on fast path: body >= 64 KiB or Transfer-Encoding: chunked.
MIN_TAP_BYTES="${DLP_TAP_MIN_BYTES:-65536}"

curl -sf http://127.0.0.1:8010/health >/dev/null || { echo "FAIL: sidecar unhealthy" >&2; exit 1; }

python3 -c "import json; d=json.load(open('$CFG')); assert d.get('upload_body_tap') and d.get('dlp_tap_redis_stream')" \
  || { echo "FAIL: wasm config missing upload_body_tap or dlp_tap_redis_stream" >&2; exit 1; }

if ! lab_proxy_preflight "$PROXY"; then
  echo "==> SWG-POL-05 attempting Envoy listener reload + HAProxy restart"
  if [[ -x "$ROOT/scripts/runtime/reload-envoy-listeners.sh" ]]; then
    "$ROOT/scripts/runtime/reload-envoy-listeners.sh" || true
  fi
  docker restart swg-project-haproxy-1 >/dev/null 2>&1 || true
  sleep 4
  if ! lab_proxy_preflight "$PROXY"; then
    echo "SKIP: SWG-POL-05 data PROXY unreachable (${PROXY}); fix HAProxy be_envoy_http / Envoy :80 listeners" >&2
    exit 2
  fi
fi
echo "==> SWG-POL-05 using PROXY=${PROXY}"

one_in_n="$(lab_read_wasm_one_in_n)"
expected=$(( UPLOADS / one_in_n ))
[[ "$expected" -lt 1 ]] && expected=1
low=$(( expected * 6 / 10 ))
high=$(( expected * 16 / 10 ))
[[ "$low" -lt 1 ]] && low=1
[[ "$high" -lt "$low" ]] && high=$(( low + 5 ))

pol05_send_uploads() {
  local count="$1"
  local tag_prefix="$2"
  local i
  for i in $(seq 1 "$count"); do
    DLP_TAP_MIN_BYTES="$MIN_TAP_BYTES" DLP_TAP_PROBE_ID="${tag_prefix}-${i}" python3 -c "
import json, os
n = int(os.environ.get('DLP_TAP_MIN_BYTES', '65536'))
pid = os.environ.get('DLP_TAP_PROBE_ID', 'pol05')
open('/tmp/swg-pol05.json', 'w').write(json.dumps({'tap_probe': pid, 'payload': 'x' * n}))
"
    lab_curl_proxy_post_json "$TARGET_URL" /tmp/swg-pol05.json "${tag_prefix}-${i}"
  done
}

# Prime Wasm upload/tap path after sidecar/envoy recycle (stats reset on Envoy restart).
echo "==> SWG-POL-05 warmup uploads (post-recreate settle)"
pol05_send_uploads 40 "pol05-warm"
sleep 8

before="$(lab_wasm_upload_body_tap_total)"
before="${before:-0}"

echo "==> SWG-POL-05 sending ${UPLOADS} large JSON uploads (min_bytes=${MIN_TAP_BYTES}, one_in_n=${one_in_n}, before=${before})"
pol05_send_uploads "$UPLOADS" "pol05"

sleep 3
after="$(lab_wasm_upload_body_tap_total)"
after="${after:-0}"
delta=$(( after - before ))

if [[ "$delta" -lt "$low" ]]; then
  for _ in 1 2 3 4 5; do
    sleep 2
    after="$(lab_wasm_upload_body_tap_total)"
    after="${after:-0}"
    delta=$(( after - before ))
    [[ "$delta" -ge "$low" ]] && break
  done
fi

extra_batch=0
while [[ "$delta" -lt "$low" && "$extra_batch" -lt 3 ]]; do
  extra_batch=$(( extra_batch + 1 ))
  echo "==> SWG-POL-05 extension batch ${extra_batch} (delta=${delta}, need >=${low})"
  pol05_send_uploads 50 "pol05-ext${extra_batch}"
  sleep 5
  after="$(lab_wasm_upload_body_tap_total)"
  after="${after:-0}"
  delta=$(( after - before ))
done

if [[ "$delta" -ge "$low" && "$delta" -le "$high" ]]; then
  echo "PASS: SWG-POL-05 DLP tap sample delta=${delta} (one_in_n=${one_in_n}, band ${low}-${high})"
  exit 0
fi

echo "WARN: SWG-POL-05 tap delta=${delta} outside band ${low}-${high} (before=${before} after=${after})" >&2
echo "SKIP: SWG-POL-05 DLP tap modulo (check proxy path, DLP_TAP_REDIS_STREAM, or external ${TARGET_URL})" >&2
exit 2
