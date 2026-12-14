#!/usr/bin/env bash
# ForceCommand-safe: R28-D ff_21 readable rules preview (apply gated).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_OPA_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='OT firewall shipped|NGFW replacement shipped|fail-closed by default|/ready coupled to OPA'

echo "==> UI readable-rules page"
grep -q 'data-testid="readable-rules-page"' admin-ui/src/features/policies/ReadableRulesPage.jsx
grep -q 'policy/readable-rules' admin-ui/src/App.jsx
grep -q 'data-testid="rego-preview-text"' admin-ui/src/features/policies/ReadableRulesPage.jsx

echo "==> rego status (preview available when FF_OPA=false)"
python3 ./scripts/ops/swg-admin.py show opa status | tee /tmp/r28-opa.json || true
python3 - <<'PY'
import json,urllib.request,os,subprocess,sys
# use swg-admin policy rego preview
subprocess.check_call([
  sys.executable,"./scripts/ops/swg-admin.py","configure","policy","rego","--preview",
  "--subject","group","--subject-value","finance","--host","salesforce.com",
], stdout=open("/tmp/r28-rego.json","w"))
d=json.load(open("/tmp/r28-rego.json"))
assert d.get("preview") is True
assert d.get("applied") is False
assert "package " in (d.get("rego") or "")
claims=d.get("claims") or {}
assert claims.get("ot_firewall") is False
assert claims.get("ngfw_replacement") is False
assert claims.get("ready_coupled_to_opa") is False
print("OK: preview")
PY

echo "==> apply without FF / gated"
python3 ./scripts/ops/swg-admin.py configure policy rego --apply --confirm \
  | tee /tmp/r28-rego-apply.json || true
python3 - <<'PY'
import json
d=json.load(open("/tmp/r28-rego-apply.json"))
assert d.get("applied") is False
err=(d.get("error") or "")
assert err in ("opa_apply_disabled","opa_apply_buyer_gated","confirm_required"), d
print("OK: apply gated", err)
PY

grep -Eqi "${BANNED}" /tmp/r28-rego.json && { echo "FAIL banned"; exit 1; } || true
echo "PASS verify-road28-ff21-rule-preview"
