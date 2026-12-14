#!/usr/bin/env bash
# ForceCommand-safe: PR17c Shadow-IT polish (Licensed).
# Honesty: not full SaaS API CASB; not blocked-all; not CRM.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='full SaaS API CASB coverage|claims blocked all shadow IT|CRM on appliance|Fully secure|Blocked all shadow IT shipped'
OUT_DIR="${PR17C_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr17c-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> P0 preamble: preflight-envoy-listeners"
[[ -x scripts/appliance/preflight-envoy-listeners.sh ]] && \
  ./scripts/appliance/preflight-envoy-listeners.sh || echo "WARN: preflight non-zero"
echo "NOTE: ForceCommand may block interactive repair-envoy-proxy.sh — use preflight + doctor only."

echo "==> compose default FF_SHADOW_IT_POLISH=false"
grep -E 'FF_SHADOW_IT_POLISH=\$\{FF_SHADOW_IT_POLISH:-false\}' docker-compose.lab-appliance.yml >/dev/null

echo "==> unit catalog category + explanation"
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
from app.analytics.shadow_catalog import category_for, risk_explanation, lookup_baseline, BaselineRisk
assert category_for("chatgpt.com") == "gen_ai"
assert category_for("dropbox.com") == "file_share"
_, tier, score = lookup_baseline("dropbox.com")
ex = risk_explanation(host="dropbox.com", tier=tier, score=score, hits=10, unique_users=2)
assert "static catalog" in ex and "does not connect to SaaS API" in ex
print("OK: categories + explanation")
PY

echo "==> show shadow-it status (may be not_configured)"
python3 ./scripts/ops/swg-admin.py show shadow-it status | tee /tmp/pr17c-status.json
grep -Eqi "${BANNED}" /tmp/pr17c-status.json && { echo "FAIL banned"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr17c-status.json"))
assert d.get("claims",{}).get("full_saas_api_casb") is False
assert d.get("claims",{}).get("crm") is False
if not d.get("ff_shadow_it_polish"):
    assert d.get("status")=="not_configured"
print("OK status=%s" % d.get("status"))
PY

# Enable polish FF for accept exercise
configured="$(python3 -c 'import json; print("true" if json.load(open("/tmp/pr17c-status.json")).get("configured") else "false")')"
if [[ "$configured" != "true" ]]; then
  echo "==> enabling FF_SHADOW_IT_POLISH for lab verify"
  APPLY_PR17C_ENABLE_FF=1 ./scripts/appliance/apply-pr17c-shadow-it.sh
  python3 ./scripts/ops/swg-admin.py show shadow-it status | tee /tmp/pr17c-status.json
fi

echo "==> seed ledger row if empty"
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
import asyncio, json
from app import database
from app.licensing.keys import shadow_ledger_key
from app.licensing.store import get_active_lic_id
from app.redis_call import redis_call

async def main():
    await database.init_redis()
    try:
        await database.init_mongo()
    except Exception:
        pass
    lic = await get_active_lic_id()
    key = shadow_ledger_key(tenant_id="global", lic_id=lic)
    raw = await redis_call(database.redis_client.get, key)
    if raw:
        print("OK: ledger already populated")
        return
    entries = {
        "dropbox.com": {
            "risk_score": 78,
            "baseline_tier": "high",
            "hits": 12,
            "unique_users": 3,
        },
        "chatgpt.com": {
            "risk_score": 80,
            "baseline_tier": "high",
            "hits": 5,
            "unique_users": 2,
        },
    }
    await redis_call(database.redis_client.set, key, json.dumps(entries))
    print("OK: seeded ledger")

asyncio.run(main())
PY

echo "==> show shadow-it ledger"
python3 ./scripts/ops/swg-admin.py show shadow-it ledger | tee /tmp/pr17c-ledger.json
grep -Eqi "${BANNED}" /tmp/pr17c-ledger.json && { echo "FAIL banned"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr17c-ledger.json"))
apps=d.get("apps") or []
assert len(apps)>=1, apps
row=apps[0]
assert row.get("category"), row
assert row.get("risk_explanation"), row
assert row.get("policy_template"), row
assert "SaaS API" in (row.get("risk_explanation") or "")
print("OK: enriched ledger count=%s category=%s" % (d.get("count"), row.get("category")))
PY

echo "==> refuse accept without --confirm"
set +e
python3 ./scripts/ops/swg-admin.py configure shadow-it accept --host dropbox.com --reason "test" >/tmp/pr17c-noc.txt 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "FAIL confirm"; exit 1; }

echo "==> configure shadow-it accept --confirm"
python3 ./scripts/ops/swg-admin.py configure shadow-it accept \
  --host dropbox.com --reason "Pilot accepted for sales demo folder share" --confirm \
  | tee /tmp/pr17c-accept.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr17c-accept.json"))
assert d.get("accepted") is True
assert d["entry"]["host"]=="dropbox.com"
assert d["entry"]["reason"]
assert d.get("claims",{}).get("full_saas_api_casb") is False
print("OK: accept-risk audit row")
PY

python3 ./scripts/ops/swg-admin.py show shadow-it accepts | tee /tmp/pr17c-accepts.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr17c-accepts.json"))
assert d.get("count",0)>=1
print("OK: accepts count=%s" % d.get("count"))
PY

{
  echo "# PR17c Shadow-IT polish — ${STAMP}"
  echo
  echo "- FF_SHADOW_IT_POLISH lab enabled for accept exercise (compose default false)"
  echo "- ledger categories + risk_explanation present"
  echo "- accept-risk audit row for dropbox.com"
  echo "- honesty: not full SaaS API CASB; not blocked-all; not CRM"
} | tee "${ARTIFACT}"
echo "FACT artifact=${ARTIFACT}"
echo "PASS verify-pr17c-shadow-it"
