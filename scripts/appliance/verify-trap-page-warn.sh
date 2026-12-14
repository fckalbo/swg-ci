#!/usr/bin/env bash
# ForceCommand-safe: trap-page warn (road_27 lite).
# Honesty: warn-only — not Fully secure / not Safe Browsing / not block-by-default.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
BANNED_CLAIM='is Fully secure|Google Safe Browsing active|block-by-default enabled|Protected estate'
OUT_DIR="${TRAP_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-trap-page-${STAMP}.md"
mkdir -p "${OUT_DIR}"

JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
ADMIN_JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" \
  --sub trap-page-warn --tenant_id global --roles auditor,admin \
  --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1)"
CLS_JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" \
  --sub trap-page-classify --tenant_id global --audience swg-classify \
  --private_key_path "$JWT_KEY" 2>/dev/null | tail -n1)"

echo "==> GET /api/v1/security/phish/status"
curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  "${SIDECAR}/api/v1/security/phish/status" | tee /tmp/trap-phish-status.json >/dev/null

python3 - <<'PY'
import json, re
d=json.load(open("/tmp/trap-phish-status.json"))
assert d.get("mode") == "warn_only", d
assert d.get("configured") is True, d
assert d.get("claims", {}).get("block_by_default") is False
assert d.get("claims", {}).get("fully_secure") is False
assert d.get("claims", {}).get("safe_browsing") is False
hon=d.get("honesty") or ""
assert "Warn-only" in hon or "warn-only" in hon.lower(), hon
assert "Safe Browsing" in hon, hon
assert "Fully secure" in hon, hon
assert "does not claim" in hon.lower(), hon
assert "demo_hosts" in d
print("OK: status warn_ready configured=%s" % d.get("configured"))
PY

echo "==> swg-admin show phish"
python3 ./scripts/ops/swg-admin.py show phish | tee /tmp/trap-cli-status.json >/dev/null
python3 -c 'import json; d=json.load(open("/tmp/trap-cli-status.json")); assert d["mode"]=="warn_only"; print("OK: CLI show phish")'

echo "==> demo host warn via Admin check"
python3 ./scripts/ops/swg-admin.py configure phish check "https://trap.example/login" --include-html \
  | tee /tmp/trap-check-warn.json >/dev/null
python3 - <<'PY'
import json, re
d=json.load(open("/tmp/trap-check-warn.json"))
assert d.get("verdict") == "warn", d
assert d.get("mode") == "warn_only"
assert d.get("verdict") != "block"
html=d.get("warn_html") or ""
assert "Warning" in html or "warning" in html.lower(), html[:200]
assert "Continue anyway" in html
assert "Go back" in html
assert "Does not claim Fully secure" in (d.get("honesty") or "")
assert "Continue anyway" in html and "Go back" in html
print("OK: demo host → warn + interstitial")
PY

echo "==> unknown host miss (not block)"
python3 ./scripts/ops/swg-admin.py configure phish check "https://example.com/" \
  | tee /tmp/trap-check-miss.json >/dev/null
python3 - <<'PY'
import json
d=json.load(open("/tmp/trap-check-miss.json"))
assert d.get("verdict") == "miss", d
assert d.get("verdict") != "block"
print("OK: miss for clean host")
PY

echo "==> POST /classify/phish (classify JWT)"
curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${CLS_JWT}")" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://phish.test.lab/bait","include_html":true}' \
  "${SIDECAR}/classify/phish" | tee /tmp/trap-classify.json >/dev/null
python3 - <<'PY'
import json
d=json.load(open("/tmp/trap-classify.json"))
assert d.get("verdict") == "warn", d
assert d.get("mode") == "warn_only"
assert "warn_html" in d
print("OK: /classify/phish warn")
PY

# Banned overclaim strings in artifacts (claims of being Fully secure / SB active)
for f in /tmp/trap-phish-status.json /tmp/trap-check-warn.json /tmp/trap-classify.json; do
  if grep -Eqi 'is Fully secure|Google Safe Browsing active|block-by-default enabled' "$f"; then
    echo "FAIL: banned claim in $f" >&2
    exit 1
  fi
done

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
fi
spa="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080/security/phish" || true)"
echo "FACT spa_phish_http=${spa}"

{
  echo "# Trap-page warn — ${STAMP}"
  echo
  echo "- mode: warn_only"
  echo "- demo warn: trap.example → warn + interstitial"
  echo "- miss: example.com → miss (not block)"
  echo "- SPA /security/phish: http=${spa}"
  echo "- honesty: not Fully secure / not Safe Browsing / not block-by-default"
  echo
  echo "## status"
  echo '```json'
  python3 -c 'import json; print(json.dumps(json.load(open("/tmp/trap-phish-status.json")), indent=2, sort_keys=True))'
  echo '```'
} >"${ARTIFACT}"
echo "FACT artifact=${ARTIFACT}"
echo "PASS verify-trap-page-warn"
