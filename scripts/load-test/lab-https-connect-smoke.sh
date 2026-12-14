#!/usr/bin/env bash
# HTTPS CONNECT smoke through SWG proxy (exercises Wasm CONNECT + L2 cache path).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROXY="${PROXY_URL:-http://127.0.0.1:80}"
OUT="${OUT_DIR:-${ROOT}/benchmark-results/https-connect-smoke-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUT"

echo "==> Ensure lab-origin with TLS"
# shellcheck source=/dev/null
source "${ROOT}/scripts/appliance/lab-harness-lib.sh"
lab_start_controlled_origin

probe() {
  local label="$1" url="$2" want="$3"
  local code body
  code=$(curl -sk -o /tmp/https-smoke-body.txt -w "%{http_code}" -x "$PROXY" --max-time 15 "$url" || echo 000)
  body=$(head -c 120 /tmp/https-smoke-body.txt 2>/dev/null || true)
  local ok=FAIL
  [[ "$code" == "$want" ]] && ok=PASS
  echo "[$ok] $label code=$code want=$want body=${body//$/\\$}"
  echo "$label,$code,$want,$body" >>"$OUT/results.csv"
}

echo "probe,url,code,want,body" >"$OUT/results.csv"
echo "==> HTTPS CONNECT probes via $PROXY"
probe "unknown-https" "https://unknown-001.controlled.lab/" 200
probe "allow-https" "https://allow-exact.controlled.lab/" 200
probe_block_connect() {
  local code
  code=$(curl -sk -o /tmp/https-smoke-body.txt -w "%{http_code}" -x "$PROXY" --max-time 15 "https://block-bloom.controlled.lab/" || echo 000)
  local ok=FAIL
  if [[ "$code" == "403" || "$code" == 000* ]]; then ok=PASS; fi
  echo "[$ok] block-https code=$code want=403-or-tunnel-block"
  echo "block-https,$code,403-or-block,$(head -c 80 /tmp/https-smoke-body.txt 2>/dev/null)" >>"$OUT/results.csv"
}
probe_block_connect

echo "==> Repeat unknown (L2 CONNECT warm)"
probe "unknown-https-2" "https://unknown-001.controlled.lab/" 200

echo "==> Envoy L2 / CONNECT log tail"
docker logs swg-project-envoy-a-1 2>&1 | grep -E "CONNECT L2 allow fast-path|L2 shared cache hit.*connect=true" | tail -5 \
  | tee "$OUT/envoy-connect.log" || true

echo "Wrote $OUT"
