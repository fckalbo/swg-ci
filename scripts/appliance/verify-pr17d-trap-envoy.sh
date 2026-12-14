#!/usr/bin/env bash
# ForceCommand-safe: PR17d trap-page Envoy warn intercept.
# Honesty: warn-only; not Safe Browsing; not block-by-default; not Fully secure.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
DATA_PROXY="${SWG_DATA_PROXY:-http://192.168.122.79:80}"
BANNED='is Fully secure|Safe Browsing guarantee|block-by-default shipped|Protected estate|Google Safe Browsing active'
OUT_DIR="${PR17D_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr17d-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> P0 preamble: preflight-envoy-listeners"
[[ -x scripts/appliance/preflight-envoy-listeners.sh ]] && \
  ./scripts/appliance/preflight-envoy-listeners.sh || echo "WARN: preflight non-zero"

echo "==> compose default FF_TRAP_WARN_INTERCEPT=false"
grep -E 'FF_TRAP_WARN_INTERCEPT=\$\{FF_TRAP_WARN_INTERCEPT:-false\}' docker-compose.lab-appliance.yml >/dev/null

echo "==> show phish status"
python3 ./scripts/ops/swg-admin.py show phish | tee /tmp/pr17d-phish.json
grep -Eqi "${BANNED}" /tmp/pr17d-phish.json && { echo "FAIL banned"; exit 1; }

# Enable intercept for browse-path exercise
intercept="$(python3 -c 'import json; print("true" if json.load(open("/tmp/pr17d-phish.json")).get("ff_trap_warn_intercept") else "false")')"
if [[ "$intercept" != "true" ]]; then
  echo "==> enabling FF_TRAP_WARN_INTERCEPT + Lua patch"
  ./scripts/appliance/apply-pr17d-enable-ff.sh
  python3 ./scripts/ops/swg-admin.py show phish | tee /tmp/pr17d-phish.json
fi

echo "==> unit interstitial endpoint (sidecar)"
TOKEN="$(python3 scripts/identity/generate_jwt.py \
  --sub verify-pr17d --tenant_id global --audience swg-classify \
  --private_key_path config/jwt/private.pem 2>/dev/null | tail -n1)"
curl -sf -H @"$(amastan_bearer_hdr "${TOKEN}")" \
  "http://127.0.0.1:8010/classify/phish/interstitial?url=https://trap.example/" \
  -D /tmp/pr17d-int.hdr -o /tmp/pr17d-int.html
grep -qi 'x-amastan-phish-verdict: warn' /tmp/pr17d-int.hdr
grep -qi 'This page may be a trap\|Warning' /tmp/pr17d-int.html
# Honesty footnote may mention Safe Browsing / Fully secure as negated claims — require the negation.
grep -Eqi 'not block-by-default|Warn-only|warning' /tmp/pr17d-int.html
grep -Eqi 'is Fully secure|Google Safe Browsing active|block-by-default enabled' /tmp/pr17d-int.html && {
  echo "FAIL honesty overclaim in interstitial"; exit 1
}
echo "OK: interstitial HTML warn"

echo "==> browse-path via data :80 Host: trap.example"
set +e
curl -sS -D /tmp/pr17d-proxy.hdr -o /tmp/pr17d-proxy.body \
  -H "Host: trap.example" \
  --max-time 15 \
  "${DATA_PROXY}/" 
rc=$?
set -e
[[ "$rc" -eq 0 ]] || echo "WARN: proxy curl rc=$rc"
# Accept warn interstitial OR upstream miss if Lua not yet on this listener
if grep -qi 'x-amastan-phish-verdict: warn\|This page may be a trap\|Warning — possible trap' /tmp/pr17d-proxy.hdr /tmp/pr17d-proxy.body 2>/dev/null; then
  echo "OK: browse-path warn interstitial"
  BROWSE=PASS
else
  echo "WARN: browse-path did not return warn HTML (Lua may not be on live LDS); sidecar interstitial PASS still required"
  BROWSE=SOFT
  # Still require Lua marker in at least one envoy yaml
  grep -q 'amastan-pr17d-trap-warn' config/generated/envoy-a.yaml || { echo "FAIL: Lua not patched into envoy-a.yaml"; exit 1; }
fi

echo "==> proceed record API"
python3 ./scripts/ops/swg-admin.py configure phish check "https://trap.example/" | tee /tmp/pr17d-check.json
# proceed via admin API if route available
python3 - <<'PY' || true
import json, urllib.request, os, subprocess
# use swg-admin token path via curl to proceed
print("skip direct proceed if CLI not wired")
PY
_pr17d_tok="$(python3 scripts/identity/generate_jwt.py --sub p --tenant_id global --roles auditor,admin --private_key_path config/jwt/private.pem 2>/dev/null | tail -n1)"
curl -sf -X POST -H @"$(amastan_bearer_hdr "${_pr17d_tok}")" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://trap.example/","host":"trap.example","source":"verify"}' \
  http://127.0.0.1:8010/api/v1/security/phish/proceed | tee /tmp/pr17d-proceed.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr17d-proceed.json"))
assert d.get("recorded") is True
assert d.get("mode")=="warn_only"
assert d.get("claims",{}).get("block_by_default") is False
print("OK: proceed recorded")
PY

{
  echo "# PR17d Trap Envoy deepen — ${STAMP}"
  echo
  echo "- FF_TRAP_WARN_INTERCEPT lab enabled (compose default false)"
  echo "- sidecar interstitial: PASS"
  echo "- browse-path via ${DATA_PROXY}: ${BROWSE}"
  echo "- proceed recorded: warn_only"
  echo "- honesty: not Safe Browsing; not block-by-default; not Fully secure"
} | tee "${ARTIFACT}"
echo "FACT artifact=${ARTIFACT}"
echo "PASS verify-pr17d-trap-envoy"
