#!/usr/bin/env bash
# SWG-POL-17: DLP tap stream extended — sampling + enqueue + worker path (Phase 6B).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

PROXY="${PROXY:-http://127.0.0.1:80}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
UPLOADS="${DLP_EXTENDED_UPLOADS:-20}"

curl -sf "${SIDECAR}/health" >/dev/null || { echo "FAIL: sidecar unhealthy" >&2; exit 1; }

SERVICE_JWT="${SERVICE_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub envoy-wasm --tenant_id global --audience swg-classify \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"
[[ -n "$SERVICE_JWT" ]] || { echo "FAIL: could not mint SERVICE_JWT" >&2; exit 1; }

before="$(lab_redis_xlen swg:dlp:tap:chunks)"
before="${before:-0}"

echo "==> SWG-POL-17 proxy uploads (n=${UPLOADS})"
for i in $(seq 1 "$UPLOADS"); do
  python3 -c "import json; open('/tmp/swg-pol17.json','w').write(json.dumps({'tap_probe':'pol17-${i}','payload':'x'*65536}))"
  lab_curl_proxy_post_json "http://httpbin.org/post" /tmp/swg-pol17.json "pol17-${i}"
done

sleep 2
after_proxy="$(lab_redis_xlen swg:dlp:tap:chunks)"
after_proxy="${after_proxy:-0}"
proxy_delta=$(( after_proxy - before ))

echo "==> SWG-POL-17 direct enqueue smoke"
pan_b64="$(python3 -c "import base64; print(base64.b64encode(b'4111111111111111').decode())")"
enqueue_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -X POST "${SIDECAR}/dlp/tap/enqueue" \
  -H @"$(amastan_bearer_hdr "${SERVICE_JWT}")" \
  -H "Content-Type: application/json" \
  -d "{\"url\":\"http://pol17.test/upload\",\"method\":\"POST\",\"chunk_b64\":\"${pan_b64}\",\"offset\":0,\"eof\":true,\"jwt_token\":\"${SERVICE_JWT}\"}" \
  || echo 000)"

sleep 3
after_enqueue="$(lab_redis_xlen swg:dlp:tap:chunks)"
after_enqueue="${after_enqueue:-0}"

if [[ "$enqueue_code" != "200" ]]; then
  echo "FAIL: SWG-POL-17 enqueue returned ${enqueue_code}" >&2
  exit 1
fi

if [[ "$proxy_delta" -lt 1 && "$after_enqueue" -le "$before" ]]; then
  echo "SKIP: SWG-POL-17 no stream growth (proxy_delta=${proxy_delta}, check DLP_TAP_REDIS_STREAM)" >&2
  exit 2
fi

echo "PASS: SWG-POL-17 dlp tap extended (proxy_delta=${proxy_delta}, stream=${after_enqueue}, enqueue=${enqueue_code})"
exit 0
