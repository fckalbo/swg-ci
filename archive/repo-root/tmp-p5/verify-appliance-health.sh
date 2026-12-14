#!/usr/bin/env bash
# Quick health probe for AI-SWG appliance (run inside VM or against localhost).
set -euo pipefail

EXIT_ON_FAIL=0
if [[ "${1:-}" == "--exit-on-fail" ]]; then
  EXIT_ON_FAIL=1
fi

fail() {
  echo "FAIL: $*" >&2
  [[ "$EXIT_ON_FAIL" == "1" ]] && exit 1
  return 0
}

ok() { echo "OK: $*"; }

SIDECAR_BASE="${SIDECAR_URL:-http://127.0.0.1:8010}"
SIDECAR_BASE="${SIDECAR_BASE%/}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

mint_classify_token() {
  python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub appliance-health --tenant_id global --roles superadmin --audience swg-classify \
    2>/dev/null | tail -n1
}

check_http() {
  local url="$1"
  local name="$2"
  if curl -sf --max-time 5 "$url" >/dev/null; then
    ok "$name ($url)"
  else
    fail "$name ($url)"
  fi
}

check_http "${SIDECAR_BASE}/health" "sidecar health"
PROXY_BASE="${ENVOY_PROXY_URL:-http://127.0.0.1:80}"
if curl -sf --max-time 10 -x "${PROXY_BASE}" http://example.com/ >/dev/null; then
  ok "envoy HTTP proxy (${PROXY_BASE} -> example.com)"
else
  fail "envoy HTTP proxy (${PROXY_BASE} -> example.com)"
fi

if command -v docker >/dev/null 2>&1; then
  if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^swg-project-envoy-a-1$'; then
    if docker exec swg-project-envoy-a-1 awk '$2 ~ /:0050$/ && $4 == "0A" {found=1} END{exit !found}' /proc/net/tcp 2>/dev/null; then
      ok "envoy-a listener port 80 bound"
    else
      fail "envoy-a port 80 not listening (run: scripts/appliance/repair-envoy-proxy.sh)"
    fi
  elif docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^swg-project-eval-envoy-1$'; then
    if docker exec swg-project-eval-envoy-1 awk '$2 ~ /:0050$/ && $4 == "0A" {found=1} END{exit !found}' /proc/net/tcp 2>/dev/null; then
      ok "eval envoy listener port 80 bound"
    else
      fail "eval envoy port 80 not listening (run: scripts/appliance/repair-envoy-proxy.sh)"
    fi
  fi
fi

CLASSIFY_TOKEN="$(mint_classify_token || true)"
if [[ -n "${CLASSIFY_TOKEN}" ]]; then
  if curl -sf --max-time 5 -H "Authorization: Bearer ${CLASSIFY_TOKEN}" "${SIDECAR_BASE}/classify/test-canary" >/dev/null; then
    ok "classify canary (${SIDECAR_BASE}/classify/test-canary)"
  else
    fail "classify canary (${SIDECAR_BASE}/classify/test-canary)"
  fi
else
  check_http "${SIDECAR_BASE}/classify/test-canary" "classify canary" || true
fi

if command -v docker >/dev/null 2>&1; then
  if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^swg-project-envoy-a-1$'; then
    ok "HA compose containers (envoy-a)"
  elif docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^swg-project-eval-'; then
    ok "eval compose containers"
  elif docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^swg-project-staging-'; then
    ok "staging compose containers"
  elif docker ps --format '{{.Names}}' 2>/dev/null | grep -q 'swg-project'; then
    ok "compose containers"
  else
    fail "no running SWG compose containers"
  fi
fi

LAN_PROXY="${ENVOY_LAN_PROXY_URL:-http://192.168.122.78:80}"
if curl -sf --max-time 10 -x "${LAN_PROXY}" http://example.com/ >/dev/null; then
  ok "envoy LAN proxy (${LAN_PROXY} -> example.com)"
else
  fail "envoy LAN proxy (${LAN_PROXY} -> example.com)"
fi

echo "verify-appliance-health: done"
