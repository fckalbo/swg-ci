#!/usr/bin/env bash
# ForceCommand-safe: R28-C ff_11 CASB view vs download granularity.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_CASB_ENABLED FF_CASB_AI_SAFE FF_POLICY_PACKS_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='full SaaS API CASB shipped|vendor API integration shipped|content inspection shipped'

echo "==> Lua response-hook stub present"
[[ -f config/envoy/lua/r28_casb_download.lua ]]
grep -q 'block_download\|content_disposition\|/api/v1/policy/casb' config/envoy/lua/r28_casb_download.lua

echo "==> UI app-rules markers"
grep -q 'data-testid="casb-app-rules"' admin-ui/src/features/security/CasbPage.jsx
grep -q 'block_download' admin-ui/src/features/security/CasbPage.jsx

echo "==> ensure CASB FF"
python3 ./scripts/ops/swg-admin.py show casb status | tee /tmp/r28-casb.json || true
# enable via packs apply path if needed
if ! python3 -c 'import json;d=json.load(open("/tmp/r28-casb.json"));import sys;sys.exit(0 if d.get("ff_casb_enabled") else 1)' 2>/dev/null; then
  ./scripts/appliance/apply-pr28-sector-packs.sh --enable-ff --skip-admin-ui || true
  R28_SKIP_ADMIN_UI=1 ./scripts/appliance/apply-road28-band.sh
fi

echo "==> upsert block_download app-rule"
python3 ./scripts/ops/swg-admin.py configure casb app-rule \
  --host drive.google.com --action block_download --path-prefix /uc --confirm \
  | tee /tmp/r28-casb-rule.json

echo "==> decide without attachment → allow_view-equivalent (not block)"
python3 ./scripts/ops/swg-admin.py configure casb decide drive.google.com --path /uc --method GET \
  | tee /tmp/r28-casb-page.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r28-casb-page.json"))
act=(d.get("action") or "").lower()
assert act in ("allow_view","allow","monitor"), d
assert act != "block", d
print("OK: page/inline not blocked")
PY

echo "==> decide with Content-Disposition attachment → block"
python3 ./scripts/ops/swg-admin.py configure casb decide drive.google.com --path /uc --method GET \
  --content-disposition 'attachment; filename="x.bin"' \
  | tee /tmp/r28-casb-dl.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r28-casb-dl.json"))
act=(d.get("action") or "").lower()
assert act == "block", d
assert d.get("attachment") is True
claims=d.get("claims") or {}
assert claims.get("full_saas_api_casb") is False
assert claims.get("vendor_api") is False
assert claims.get("content_inspection") is False
hon=(d.get("honesty") or "").lower()
assert "not full saas" in hon or "casb-lite" in hon
print("OK: attachment blocked")
PY

echo "==> monitor rule logs allow"
python3 ./scripts/ops/swg-admin.py configure casb app-rule \
  --host monitor-r28.example.lab --action monitor --confirm \
  | tee /tmp/r28-casb-mon.json
python3 ./scripts/ops/swg-admin.py configure casb decide monitor-r28.example.lab \
  | tee /tmp/r28-casb-mon-d.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r28-casb-mon-d.json"))
assert (d.get("action") or "").lower() == "monitor", d
print("OK: monitor")
PY

grep -Eqi "${BANNED}" /tmp/r28-casb-dl.json && { echo "FAIL banned"; exit 1; } || true
echo "PASS verify-road28-ff11-casb-view-download"
