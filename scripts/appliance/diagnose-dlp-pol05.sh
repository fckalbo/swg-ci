#!/usr/bin/env bash
# ForceCommand-safe: diagnose SWG-POL-05 Wasm upload_body_tap counter path.
# Prints PROXY reachability, Envoy admin metric scrape, one probe upload, and XLEN note.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh"

DATA_IP="${SWG_DATA_IP:-}"
if [[ -z "$DATA_IP" && -f "$ROOT/config/dynamic/appliance-lan-ip.env" ]]; then
  # shellcheck disable=SC1090
  source "$ROOT/config/dynamic/appliance-lan-ip.env" || true
  DATA_IP="${SWG_DATA_IP:-}"
fi
DATA_IP="${DATA_IP:-192.168.122.79}"

echo "==> POL-05 diagnose $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "DATA_IP=${DATA_IP}"

echo "==> wasm_plugin_config.json tap flags"
python3 -c "
import json
d=json.load(open('${ROOT}/config/generated/wasm_plugin_config.json'))
print('upload_body_tap=', d.get('upload_body_tap'))
print('dlp_tap_redis_stream=', d.get('dlp_tap_redis_stream'))
print('upload_tap_one_in_n=', d.get('upload_tap_one_in_n'))
"

echo "==> PROXY reachability"
for p in "http://127.0.0.1:80" "http://${DATA_IP}:80"; do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -x "$p" http://example.com/ 2>/dev/null || echo 000)"
  echo "proxy=${p} via_example_com http_code=${code}"
done

echo "==> Envoy admin host scrape (9901/9902)"
for u in http://127.0.0.1:9901/ready http://127.0.0.1:9902/ready; do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$u" 2>/dev/null || echo 000)"
  echo "${u} -> ${code}"
done

echo "==> Metric lines (host prometheus)"
for port in 9901 9902; do
  echo "-- :${port}"
  curl -s --max-time 3 "http://127.0.0.1:${port}/stats/prometheus" 2>/dev/null \
    | grep -E 'swg_wasm_upload_body_tap|swg_wasm_upload_fast' | head -20 || echo "(none or unreachable)"
done

echo "==> Metric via docker exec envoy containers"
for c in swg-project-envoy-a-1 swg-project-envoy-b-1; do
  echo "-- ${c}"
  docker exec "$c" bash -c 'curl -s --max-time 3 http://127.0.0.1:9901/stats/prometheus' 2>/dev/null \
    | grep -E 'swg_wasm_upload_body_tap|swg_wasm_upload_fast' | head -20 || echo "(none or exec failed)"
done

echo "==> lab_wasm_upload_body_tap_total via harness = $(lab_wasm_upload_body_tap_total)"

echo "==> One large JSON upload via data PROXY"
PROXY="http://${DATA_IP}:80"
MIN_TAP_BYTES=65536
python3 -c "
import json, os
n=int(os.environ.get('DLP_TAP_MIN_BYTES','65536'))
open('/tmp/swg-pol05-diag.json','w').write(json.dumps({'tap_probe':'diag','payload':'x'*n}))
"
before="$(lab_wasm_upload_body_tap_total)"
# Force tap sample: one_in_n may skip; send 30 to land ~3 taps when n=10
for i in $(seq 1 30); do
  DLP_TAP_MIN_BYTES="$MIN_TAP_BYTES" lab_curl_proxy_post_json "http://example.com/" /tmp/swg-pol05-diag.json "diag-${i}" "$PROXY"
done
sleep 2
after="$(lab_wasm_upload_body_tap_total)"
echo "before=${before} after=${after} delta=$(( after - before )) PROXY=${PROXY}"

echo "==> Redis tap stream XLEN (worker ready)"
docker exec swg-project-dlp-worker-1 curl -fsS --max-time 5 http://127.0.0.1:8000/ready 2>/dev/null || echo '{}'

echo "==> Ops note: if DLP_WORKER_EXTERNAL=1 and XLEN rises without a healthy dlp-worker consumer, alert on lag (DeepSeek gated-worker warning)."
echo "DONE"
