#!/usr/bin/env bash
# ForceCommand-safe: road_26 slice C — ff_3 shadow-IT allow/block action.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_SHADOW_IT_POLISH

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${R26_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road26-ff3-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> ensure FF_SHADOW_IT_POLISH for lab"
STATUS="$(python3 ./scripts/ops/swg-admin.py show shadow-it status 2>/dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("status"))' || echo not_configured)"
if [[ "${STATUS}" != "ok" ]]; then
  echo "FACT status=${STATUS} — enable-ff-shadow-it recreate"
  ./scripts/appliance/enable-ff-shadow-it.sh
  # Re-copy polish modules after recreate
  ./scripts/appliance/sidecar-hot-patch-restore.sh || true
fi
STATUS2="$(python3 ./scripts/ops/swg-admin.py show shadow-it status | python3 -c 'import sys,json; print(json.load(sys.stdin).get("status"))')"
[[ "${STATUS2}" == "ok" ]] || { echo "FAIL: shadow-it still ${STATUS2}"; exit 1; }

python3 ./scripts/ops/swg-admin.py configure shadow-it action \
  --host dropbox.com --action block --reason 'r26 lab block action' --confirm \
  | tee /tmp/r26-ff3-action.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff3-action.json"))
assert d.get("ok") is True
assert d.get("action")=="block"
delta=d.get("policy_delta") or {}
# E-54: nothing reads the delta list, so the choice is recorded and never "applied".
assert delta.get("applied") is False
assert delta.get("state") == "recorded"
claims=d.get("claims") or {}
assert claims.get("full_saas_api_casb") is False
assert claims.get("blocked_all_shadow_it") is False
assert claims.get("crm") is False
hon=(d.get("honesty") or "").lower()
assert "saas" in hon or "casb" in hon
print("OK: shadow action block")
PY

# accept-risk retained
python3 ./scripts/ops/swg-admin.py configure shadow-it accept \
  --host dropbox.com --reason 'r26 retain accept' --template accept_risk --confirm \
  | tee /tmp/r26-ff3-accept.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff3-accept.json"))
assert d.get("accepted") is True
print("OK: accept-risk retained")
PY

{
  echo "# road_26 ff_3 shadow-it ${STAMP}"
  echo "- action block → recorded, not enforced (applied false); accept-risk retained"
  echo "- not full SaaS API CASB; not blocked all shadow IT"
} > "${ARTIFACT}"
echo "PASS verify-road26-ff3-shadowit artifact=${ARTIFACT}"
