#!/usr/bin/env bash
# ForceCommand-safe: E2 dlp_cases + retention flag + SIEM case mapper smoke.
set -euo pipefail
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

echo "==> cases module + retention + prevent/kernel gates"
docker exec -i "$SIDECAR" python - <<'PY'
from app import config
from app.dlp.cases import CASE_STATUSES, default_case, serialize_case
from app.dlp.evidence_store import evidence_retention_days
from app.workers.siem_forwarder import siem_event_from_dlp_case

assert "assigned" in CASE_STATUSES
raw = default_case(tenant_id="lab", correlation_id="corr-e2", event_id="e2")
ser = serialize_case(raw)
assert ser["case_status"] == "new"
assert ser["correlation_id"] == "corr-e2"
days = evidence_retention_days()
assert days >= 0
assert getattr(config, "DLP_BODY_PREVENT_EXT_PROC", False) is False
assert getattr(config, "DLP_ENDPOINT_KERNEL_USB", False) is False
ev = siem_event_from_dlp_case(
    {
        "tenant_id": "lab",
        "correlation_id": "corr-e2",
        "case_status": "assigned",
        "assignee": "soc@lab",
    }
)
assert ev and ev["event_type"] == "dlp_case"
print("PASS cases+gates retention_days=", days, "prevent=", config.DLP_BODY_PREVENT_EXT_PROC)
PY

echo "==> PATCH route present"
grep -q 'patch_dlp_event_case' "$ROOT/sidecar/app/routes/dlp_events.py"
grep -q 'dlp_cases_collection' "$ROOT/sidecar/app/database.py"
echo "PASS routes/database wired"

echo "==> compose pins"
grep -q 'DLP_EVIDENCE_RETENTION_DAYS' "$ROOT/docker-compose.lab-appliance.yml"
grep -q 'DLP_BODY_PREVENT_EXT_PROC=0' "$ROOT/docker-compose.lab-appliance.yml"
grep -q 'DLP_ENDPOINT_KERNEL_USB=0' "$ROOT/docker-compose.lab-appliance.yml"
echo "PASS compose pins"

echo "==> mongo dlp_cases upsert (best-effort if ledger empty)"
docker exec -i "$SIDECAR" python - <<'PY'
import asyncio
from app import database
from app.dlp import cases

async def main():
    await database.init_mongo()
    assert database.dlp_cases_collection is not None
    doc = await database.dlp_events_collection.find_one(
        {"correlation_id": {"$exists": True, "$nin": [None, ""]}},
        sort=[("timestamp", -1)],
    )
    if not doc:
        print("SKIP no dlp_events with correlation_id")
        return
    corr = str(doc["correlation_id"])
    tid = str(doc.get("tenant_id") or "global")
    await cases.upsert_case(
        tenant_id=tid,
        correlation_id=corr,
        event_id=str(doc["_id"]),
        case_status="assigned",
        assignee="soc@lab",
        notes="e2 verify",
    )
    got = await cases.get_case_for_correlation(tid, corr)
    assert got and got.get("case_status") == "assigned"
    print("PASS mongo case upsert corr=", corr)

asyncio.run(main())
PY

echo "verify-dlp-e2-cases: done"
