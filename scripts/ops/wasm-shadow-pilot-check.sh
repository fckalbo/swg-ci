#!/usr/bin/env bash
# Validate Wasm edge-policy shadow mode before flipping enforce=true.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
PROJECT="${COMPOSE_PROJECT_NAME:-swg-project}"

section() { printf '\n==> %s\n' "$1"; }
pass() { echo "OK: $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

section "Envoy Wasm config (repo artifacts)"
if grep -q '"shadow"[[:space:]]*:[[:space:]]*true' config/generated/envoy.yaml config/dynamic/listeners.yaml 2>/dev/null; then
  grep -q '"enforce"[[:space:]]*:[[:space:]]*false' config/generated/envoy.yaml config/dynamic/listeners.yaml \
    || fail 'Wasm shadow soak requires enforce:false in Envoy config'
  pass 'shadow=true enforce=false (pilot soak mode)'
elif grep -q '"enforce"[[:space:]]*:[[:space:]]*true' config/generated/wasm_plugin_config.json config/generated/envoy.yaml 2>/dev/null; then
  pass 'enforce=true in wasm_plugin_config (post-soak production mode)'
elif [[ "${CI:-}" == "true" ]]; then
  templates=(config/envoy.yaml.tmpl config/envoy-a.yaml.tmpl config/envoy-b.yaml.tmpl config/envoy-standard.yaml.tmpl)
  for template in "${templates[@]}"; do
    [[ -f "$template" ]] || fail "tracked Envoy template missing: $template"
    # One per Wasm filter (envoy-standard also has the HTTPS inspection listener).
    [[ "$(grep -Fc '__AMASTAN_WASM_PLUGIN_CONFIG__' "$template" || true)" -ge 1 ]] \
      || fail "Envoy template must contain a Wasm config placeholder: $template"
  done
  python3 scripts/security/check-tracked-config-secrets.py
  echo "SKIP: runtime Wasm shadow/enforce mode is not checked in CI; generated policy config is intentionally untracked."
else
  fail 'Wasm plugin config not found (expected shadow soak or enforce production artifacts)'
fi

section "Edge policy snapshot on disk (sidecar leader)"
policy_ok=0
for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-sidecar-a swg-sidecar-b; do
  if docker exec "$c" test -f /etc/envoy/policy/current.json 2>/dev/null; then
    policy_ok=1
    pass "current.json present in ${c}"
    break
  fi
done
if [[ "$policy_ok" -eq 0 ]]; then
  echo "WARN: current.json not found — run: make bootstrap-policy-lists" >&2
fi

section "Sidecar classify header (X-Policy-Hit-Type)"
TOKEN="$("$ROOT/scripts/identity/generate_jwt.py" --sub pilot --tenant_id global --audience swg-classify 2>/dev/null || true)"
if [[ -z "$TOKEN" ]]; then
  echo "WARN: could not mint JWT — skip classify probe" >&2
else
  hdr="$(curl -fsS -X POST "${SIDECAR_URL}/classify" \
    -H "Content-Type: application/json" \
    -H @"$(amastan_bearer_hdr "${TOKEN}")" \
    -d '{"url":"https://example.com/","method":"GET","ja3_hash":""}' \
    -D - -o /dev/null 2>/dev/null | tr -d '\r' | grep -i '^x-policy-hit-type:' || true)"
  if [[ -n "$hdr" ]]; then
    pass "classify returns ${hdr}"
  else
    echo "WARN: X-Policy-Hit-Type missing (sidecar may still classify — check PolicyService)" >&2
  fi
fi

section "Prometheus edge-policy metrics (if scraped)"
if curl -fsS http://127.0.0.1:9090/-/ready -o /dev/null 2>/dev/null; then
  curl -fsS 'http://127.0.0.1:9090/api/v1/query?query=swg_classify_requests_total' | grep -q '"status":"success"' \
    && pass 'Prometheus has classify metrics' \
    || echo "WARN: classify metrics not yet visible in Prometheus" >&2
  curl -fsS 'http://127.0.0.1:9090/api/v1/query?query=swg_wasm_shadow_mismatch_total' | grep -q '"status":"success"' \
    && pass 'Prometheus exposes swg_wasm_shadow_mismatch_total' \
    || echo "WARN: swg_wasm_shadow_mismatch_total not yet visible (OK before first mismatch)" >&2
else
  echo "WARN: Prometheus not reachable on :9090" >&2
fi

cat <<'EOF'

Wasm shadow pilot check complete; verify runtime mode on a synced appliance before enabling enforcement.

Before enforce=true:
  1. Run this script daily for 48h of real traffic (or make pilot-client-test in a loop).
  2. Watch Grafana dashboard S4-6 / classify panels for anomalies.
  3. Flip enforce on envoy-a only first (canary), then envoy-b.

EOF
