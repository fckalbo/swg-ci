#!/usr/bin/env bash
# ForceCommand-safe: R28-A ff_12 sector packs deepen (basic+hardened; removes_existing_rule).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_POLICY_PACKS_ENABLED FF_CASB_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='compliance-certified shipped|regulator-approved shipped|accreditation pack shipped|SCAN_FAIL_MODE flipped by pack|full SaaS API CASB shipped|AI catches all'

echo "==> pack YAML catalog (6 sector + lab-demo)"
for f in edu.yaml edu-hardened.yaml bank.yaml bank-hardened.yaml gov.yaml gov-hardened.yaml lab-demo.yaml; do
  [[ -f "config/policy-packs/${f}" ]] || { echo "FAIL missing $f"; exit 1; }
done
grep -qi 'not compliance-certified\|NOT compliance-certified\|not a compliance' config/policy-packs/edu.yaml \
  || grep -qi 'Starter template' config/policy-packs/edu.yaml \
  || { echo "FAIL: edu honesty missing"; exit 1; }

echo "==> Admin UI honesty markers"
grep -q 'data-testid="policy-packs-page"' admin-ui/src/features/policies/PolicyPacksPage.jsx
grep -q 'policy-packs-not-certified\|not compliance-certified' admin-ui/src/features/policies/PolicyPacksPage.jsx

echo "==> ensure packs FF via recreate if needed"
python3 ./scripts/ops/swg-admin.py show packs | tee /tmp/r28-packs.json
STATUS="$(python3 -c 'import json;d=json.load(open("/tmp/r28-packs.json"));print(d.get("status") or ("ok" if d.get("configured") else "not_configured"))')"
if [[ "${STATUS}" != "ok" ]]; then
  ./scripts/appliance/apply-pr28-sector-packs.sh --enable-ff --skip-admin-ui
  R28_SKIP_ADMIN_UI=1 ./scripts/appliance/apply-road28-band.sh
  python3 ./scripts/ops/swg-admin.py show packs | tee /tmp/r28-packs.json
  STATUS="$(python3 -c 'import json;d=json.load(open("/tmp/r28-packs.json"));print(d.get("status") or ("ok" if d.get("configured") else "not_configured"))')"
  [[ "${STATUS}" == "ok" ]] || { echo "FAIL: packs not_configured"; exit 1; }
fi

python3 - <<'PY'
import json
d=json.load(open("/tmp/r28-packs.json"))
names={c.get("name") for c in (d.get("catalog") or [])}
for need in ("edu","edu-hardened","bank","bank-hardened","gov","gov-hardened","lab-demo"):
    assert need in names, (need, names)
claims=d.get("claims") or {}
assert claims.get("compliance_certified") is False, claims
assert claims.get("engine_rewrite") is False
hon=(d.get("honesty") or "").lower()
assert "not compliance-certified" in hon or "starter" in hon, hon
assert "compliance-certified shipped" not in hon
print("OK: catalog 6+lab + claims")
PY
grep -Eqi "${BANNED}" /tmp/r28-packs.json && { echo "FAIL banned in list"; exit 1; } || true

echo "==> dry-run each of 6 packs"
for pack in edu edu-hardened bank bank-hardened gov gov-hardened; do
  python3 ./scripts/ops/swg-admin.py configure policy import-pack --pack "$pack" --dry-run --confirm \
    | tee "/tmp/r28-${pack}-dry.json"
  python3 - <<PY
import json
d=json.load(open("/tmp/r28-${pack}-dry.json"))
prev=d.get("preview") or d
delta=prev.get("delta") or d.get("delta") or {}
assert "add_count" in delta or "add" in delta, delta
assert "removes_existing_rule_count" in delta or "removes_existing_rule" in delta, delta
claims=prev.get("claims") or d.get("claims") or {}
assert claims.get("compliance_certified") is False
print("OK dry-run ${pack}")
PY
done

echo "==> apply edu (no removes expected on fresh)"
python3 ./scripts/ops/swg-admin.py configure policy import-pack --pack edu --confirm \
  | tee /tmp/r28-edu-apply.json
grep -Eqi "${BANNED}" /tmp/r28-edu-apply.json && { echo "FAIL banned apply"; exit 1; } || true

echo "PASS verify-road28-ff12-packs"
