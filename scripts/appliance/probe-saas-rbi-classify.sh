#!/usr/bin/env bash
# ForceCommand-safe: classify a SaaS host and print RBI/capacity decision fields.
set -euo pipefail
HOST="${1:-chatgpt.com}"
URL="${2:-https://${HOST}/}"
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"

docker exec -i "$SIDECAR" python - <<PY
import asyncio, json
from fastapi import BackgroundTasks
from unittest.mock import MagicMock
from app import config, database
from app.policy.service import host_matches_saas_rbi, _rbi_decision_with_goblin
from app.policy.models import PolicyOutcome

async def main():
    print("DLP_SAAS_RBI_HOSTS", sorted(config.DLP_SAAS_RBI_HOSTS))
    print("match", host_matches_saas_rbi("${HOST}"))
    print("overflow", config.GOBLIN_OVERFLOW_ACTION, "max", config.GOBLIN_LICENCE_MAX_SESSIONS)
    await database.init_mongo()
    from app import rbi_service
    active = await rbi_service.count_active_sessions_soft()
    print("active_sessions", active)
    # Use real handoff path
    clf = MagicMock()
    clf.log_and_update_wildcard = MagicMock()
    clf._timing_emit = MagicMock()
    d = await _rbi_decision_with_goblin(
        clf=clf,
        url="${URL}",
        method="GET",
        score=0.0,
        reason="saas_rbi_host",
        hit_type="saas_rbi_host",
        background_tasks=BackgroundTasks(),
        user_id="win11-probe",
        peer_ip="192.168.122.21",
        ja3_hash="",
        channel="web",
        _timing=None,
    )
    resp = dict(d.response or {})
    # trim html
    if resp.get("block_html"):
        resp["block_html_snip"] = (resp.pop("block_html") or "")[:240]
    print("outcome", d.outcome)
    print("response", json.dumps(resp, default=str)[:2000])

asyncio.run(main())
PY

echo "==> live POST /classify (GET + CONNECT)"
for method in GET CONNECT; do
  echo "--- method=$method"
  docker exec -i "$SIDECAR" curl -sS --max-time 12 \
    -X POST http://127.0.0.1:8000/classify \
    -H 'content-type: application/json' \
    -d "{\"url\":\"${URL}\",\"method\":\"${method}\",\"channel\":\"web\"}" || true
  echo
done

