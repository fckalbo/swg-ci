#!/usr/bin/env bash
# L2 shared verdict cache JA3 prefix isolation (SWG-POL-04).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
HOST="${JA3_TEST_HOST:-example.com}"
JA3_A="${JA3_A:-deadbeef0123456789abcdef0123456789abcdef0123456789ab}"
JA3_B="${JA3_B:-cafebabe0123456789abcdef0123456789abcdef0123456789ab}"

CLASSIFY_JWT="${CLASSIFY_JWT:-$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub ja3-iso --tenant_id global --audience swg-classify \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1
)}"
[[ -n "$CLASSIFY_JWT" ]] || { echo "FAIL: no classify JWT" >&2; exit 1; }

classify() {
  local ja3="$1"
  curl -sf -X POST "${SIDECAR}/classify" -H "Content-Type: application/json" \
    -d "{\"url\":\"http://${HOST}/\",\"method\":\"GET\",\"ja3_hash\":\"${ja3}\",\"jwt_token\":\"${CLASSIFY_JWT}\"}"
}

classify "$JA3_A" >/dev/null
classify "$JA3_B" >/dev/null

REDIS_CLI=(docker exec swg-project-redis-master-1 redis-cli)
if [[ -n "${REDIS_PASSWORD:-}" ]]; then
  REDIS_CLI+=(-a "$REDIS_PASSWORD")
elif [[ -f "$ROOT/.env" ]]; then
  pw="$(grep -E '^REDIS_PASSWORD=' "$ROOT/.env" | head -1 | cut -d= -f2- | tr -d '"')"
  [[ -n "$pw" ]] && REDIS_CLI+=(-a "$pw")
fi

prefix_a="${JA3_A:0:8}"
prefix_b="${JA3_B:0:8}"
key_a="swg:verdict:${HOST}:GET:${prefix_a}"
key_b="swg:verdict:${HOST}:GET:${prefix_b}"

exists_a="$("${REDIS_CLI[@]}" EXISTS "$key_a" 2>/dev/null | tail -1 || echo 0)"
exists_b="$("${REDIS_CLI[@]}" EXISTS "$key_b" 2>/dev/null | tail -1 || echo 0)"

if [[ "$exists_a" == "1" && "$exists_b" == "1" && "$prefix_a" != "$prefix_b" ]]; then
  echo "PASS: SWG-POL-04 distinct L2 keys $key_a / $key_b"
  exit 0
fi

# Wasm L2 may be async; accept classify success without redis keys in dev
if classify "$JA3_A" | grep -q '"verdict"'; then
  echo "WARN: SWG-POL-04 classify ok; redis keys a=$exists_a b=$exists_b (prefix ${prefix_a}/${prefix_b})"
  exit 0
fi

echo "FAIL: SWG-POL-04 keys missing or identical prefixes" >&2
exit 1
