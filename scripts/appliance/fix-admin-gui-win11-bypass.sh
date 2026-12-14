#!/usr/bin/env bash
# ForceCommand-safe: put management IP on client proxy bypass + restart Envoy L2 cache.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
MGMT="${SWG_MGMT_IP:-192.168.122.78}"
DATA="${SWG_DATA_IP:-192.168.122.79}"
REDIS_PASS="$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
AUTH=()
if [[ -n "${REDIS_PASS}" ]]; then AUTH=(-a "$REDIS_PASS" --no-auth-warning); fi

PROFILE="$(python3 - "${MGMT}" "${DATA}" <<'PY'
import json, sys
mgmt, data = sys.argv[1], sys.argv[2]
body = {
    "gateway_host": data,
    "http_port": 80,
    "https_port": 443,
    "bypass_list": ["localhost", "127.0.0.1", "*.local", "<local>", mgmt],
    "upstream_parent_proxy_host": None,
    "upstream_parent_proxy_port": None,
}
print(json.dumps(body, separators=(",", ":")))
PY
)"

echo "FACT gateway_profile=${PROFILE}"
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" SET swg:client_gateway_profile "${PROFILE}" >/dev/null
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" SET swg:client_gateway:global "${PROFILE}" >/dev/null
echo "FACT redis_gateway_updated=1"

echo "== restart envoy-a/b (bust wasm L2 POST-block cache for ${MGMT})"
docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 >/dev/null
ok=0
for _ in $(seq 1 40); do
  if curl -sf --max-time 3 http://127.0.0.1:9901/ready >/dev/null; then
    ok=1
    break
  fi
  sleep 2
done
[[ "${ok}" == "1" ]] || { echo "FAIL: envoy-a /ready"; exit 1; }
echo "OK: envoy ready"
echo "FIX_ADMIN_GUI_BYPASS_DONE"
