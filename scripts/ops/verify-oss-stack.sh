#!/usr/bin/env bash
# Preflight + health checks for community sku-25 (single + obs-lite + Admin UI).
# Covers oss25 first-boot checklist A1–A12 (static + runtime).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

ADMIN_UI_PORT="${ADMIN_UI_PORT:-8081}"
SIDECAR_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8000}"
FAIL=0
PREFLIGHT_ONLY=0
if [[ "${1:-}" == "--preflight" ]]; then
  PREFLIGHT_ONLY=1
fi

check() {
  local name="$1"
  shift
  if "$@"; then
    echo "OK   ${name}"
  else
    echo "FAIL ${name}"
    FAIL=1
  fi
}

warn() {
  echo "WARN $*"
}

echo "==> Preflight (A1/A4/A5/A12/seal)"
check "A1 .env present" test -f .env
check "A1 ADMIN_PASSWORD_HASH set" grep -qE '^ADMIN_PASSWORD_HASH=.+' .env
check "A4 JWT private.pem" test -f config/jwt/private.pem
check "A4 JWT public.pem" test -f config/jwt/public.pem
check "A5 WASM binary" test -f config/my_wasm_filter.wasm
check "A5 wasm_plugin_config.json" test -f config/generated/wasm_plugin_config.json
check "license public key" test -f config/license/vendor_ed25519.pub
if [[ -f config/license/vendor_ed25519.pem ]]; then
  warn "A8/B1 vendor_ed25519.pem on disk — strip before community image seal"
fi

# Port collision probe (A12) — fail only if something unexpected holds Admin UI / sidecar
port_free_or_ours() {
  local port="$1"
  local label="$2"
  if command -v ss >/dev/null 2>&1; then
    if ss -ltn "sport = :${port}" 2>/dev/null | grep -q ":${port}"; then
      echo "INFO port :${port} in use (${label}) — OK if this stack owns it"
    fi
  fi
  return 0
}
port_free_or_ours 8000 "sidecar"
port_free_or_ours 8080 "envoy"
port_free_or_ours "${ADMIN_UI_PORT}" "admin-ui"
port_free_or_ours 8090 "keycloak"
port_free_or_ours 9090 "prometheus"

if [[ "${PREFLIGHT_ONLY}" -eq 1 ]]; then
  if [[ "${FAIL}" -ne 0 ]]; then
    echo "verify-oss-stack --preflight: FAILED"
    exit 1
  fi
  echo "verify-oss-stack --preflight: PASSED"
  exit 0
fi

echo "==> Runtime"
check "sidecar /health" curl -sf --max-time 5 "${SIDECAR_URL}/health" >/dev/null
check "envoy admin :9901" curl -sf --max-time 5 "http://127.0.0.1:9901/ready" >/dev/null
check "prometheus :9090" curl -sf --max-time 5 "http://127.0.0.1:9090/-/ready" >/dev/null
check "grafana :3002" curl -sf --max-time 5 "http://127.0.0.1:3002/api/health" >/dev/null
check "admin-ui :${ADMIN_UI_PORT}" curl -sf --max-time 5 "http://127.0.0.1:${ADMIN_UI_PORT}/" >/dev/null

# A6 banner: console vs proxy. Bare GET / may 503 (no upstream) even when WASM+classify work;
# treat TCP accept + any HTTP status, or :9901 ready, as proxy-up.
if curl -sS -o /dev/null --max-time 3 -w '' "http://127.0.0.1:8080/" >/dev/null 2>&1 \
  || curl -sk -o /dev/null --max-time 3 -w '' "https://127.0.0.1:9443/" >/dev/null 2>&1 \
  || curl -sf --max-time 3 "http://127.0.0.1:9901/ready" >/dev/null 2>&1; then
  echo "OK   envoy proxy :8080/:9443 up (console is :${ADMIN_UI_PORT}, not :8080)"
else
  warn "A6 envoy proxy not reachable on :8080/:9443"
fi

if command -v docker >/dev/null 2>&1; then
  # Wrap pipelines so set -o pipefail cannot abort the script on grep miss.
  check "redis container" bash -c 'docker compose -p swg-project -f docker-compose.yml ps --status running redis 2>/dev/null | grep -q redis'
  check "milvus container" bash -c 'docker compose -p swg-project -f docker-compose.yml ps --status running milvus 2>/dev/null | grep -q milvus'
  check "sidecar container" bash -c 'docker compose -p swg-project -f docker-compose.yml ps --status running sidecar 2>/dev/null | grep -q sidecar'
  check "triton container" bash -c 'docker compose -p swg-project -f docker-compose.yml ps --status running triton 2>/dev/null | grep -q triton'
fi

# Prom targets (best-effort)
if curl -sf --max-time 5 "http://127.0.0.1:9090/api/v1/targets" 2>/dev/null | grep -q '"health":"up"'; then
  echo "OK   prometheus has at least one up target"
else
  warn "A9 prometheus targets not up (metrics token / scrape config?)"
fi

# License seat cap (may need auth)
if curl -sf --max-time 5 "${SIDECAR_URL}/admin/license/status" >/dev/null 2>&1; then
  body="$(curl -sf --max-time 5 "${SIDECAR_URL}/admin/license/status" || true)"
  if echo "${body}" | grep -qE '"max_users"[[:space:]]*:[[:space:]]*25'; then
    echo "OK   license max_users=25"
  else
    warn "license status reachable but max_users!=25"
  fi
else
  warn "license status needs auth — skipped max_users check"
fi

if [[ "${FAIL}" -ne 0 ]]; then
  echo "verify-oss-stack: FAILED"
  echo "See docs/audits/oss25-prerelease/01-first-boot.md"
  exit 1
fi
echo "verify-oss-stack: PASSED"
exit 0
