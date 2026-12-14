#!/usr/bin/env bash
# ForceCommand-safe: W7 capacity overflow + SOC case + retention pins.
set -euo pipefail
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

echo "==> overflow config + no generic new-session fallback in source"
docker exec -i "$SIDECAR" python - <<'PY'
from app import config
from app.policy import service as policy_service
import inspect
src = inspect.getsource(policy_service._rbi_decision_with_goblin)
assert "user/sessions/new?url=" not in src, "generic Goblin new-session fallback must be gone"
assert "create_or_reuse_saas_rbi_session" in src
assert "rbi_capacity_full" in src
assert getattr(config, "GOBLIN_OVERFLOW_ACTION", "") == "busy_page"
hosts = getattr(config, "DLP_SAAS_RBI_HOSTS", frozenset()) or frozenset()
assert "chatgpt.com" in hosts or "openai.com" in hosts
assert "slack.com" not in hosts and "dropbox.com" not in hosts, hosts
print("PASS overflow=busy_page hosts=", sorted(hosts))
PY

echo "==> capacity busy_page decision (mocked pool full)"
docker exec -i "$SIDECAR" python - <<'PY'
import asyncio
from unittest.mock import MagicMock
from fastapi import BackgroundTasks
from app.policy import service as policy_service
from app.policy.models import PolicyOutcome
from app import rbi_service

async def main():
    async def handoff(**_k):
        return {"status": "capacity_full", "active": 2, "max_sessions": 2}
    rbi_service.create_or_reuse_saas_rbi_session = handoff
    clf = MagicMock()
    clf.log_and_update_wildcard = MagicMock()
    clf._timing_emit = MagicMock()
    d = await policy_service._rbi_decision_with_goblin(
        clf=clf, url="https://chatgpt.com/", method="GET", score=0.0,
        reason="saas_rbi_host", hit_type="saas_rbi_host",
        background_tasks=BackgroundTasks(), user_id="w7", peer_ip=None,
        ja3_hash="", channel="web", _timing=None,
    )
    assert d.outcome == PolicyOutcome.BLOCK
    assert d.response.get("scan_path") == "rbi_capacity_full"
    assert "sessions/new" not in str(d.response)
    assert "pool full" in (d.response.get("block_html") or "").lower()
    print("PASS busy_page decision")

asyncio.run(main())
PY

echo "==> case upsert + retention pin"
docker exec -i "$SIDECAR" python - <<'PY'
import asyncio
from app import database, config
from app.dlp import cases

async def main():
    await database.init_mongo()
    assert int(config.DLP_EVIDENCE_RETENTION_DAYS) >= 0
    assert config.DLP_BODY_PREVENT_EXT_PROC is False
    assert config.DLP_ENDPOINT_KERNEL_USB is False
    doc = await database.dlp_events_collection.find_one(
        {"correlation_id": {"$exists": True, "$nin": [None, ""]}},
        sort=[("timestamp", -1)],
    )
    if not doc:
        print("SKIP case upsert (no dlp_events)")
        return
    corr = str(doc["correlation_id"])
    tid = str(doc.get("tenant_id") or "global")
    await cases.upsert_case(
        tenant_id=tid, correlation_id=corr, event_id=str(doc["_id"]),
        case_status="assigned", assignee="soc@lab", notes="w7",
    )
    await cases.upsert_case(
        tenant_id=tid, correlation_id=corr, event_id=str(doc["_id"]),
        case_status="resolved", notes="w7 done",
    )
    got = await cases.get_case_for_correlation(tid, corr)
    assert got and got.get("case_status") == "resolved"
    print("PASS case assign→resolve corr=", corr, "retention_days=", config.DLP_EVIDENCE_RETENTION_DAYS)

asyncio.run(main())
PY

echo "==> compose pins"
grep -q 'GOBLIN_LICENCE_MAX_SESSIONS' "$ROOT/docker-compose.lab-appliance.yml"
grep -q 'chatgpt.com,openai.com,claude.ai,gemini.google.com' "$ROOT/docker-compose.lab-appliance.yml"
! grep -qE 'DLP_SAAS_RBI_HOSTS=.*slack.com' "$ROOT/docker-compose.lab-appliance.yml"
echo "PASS compose pins"

echo "verify-dlp-w7-soc: done"
