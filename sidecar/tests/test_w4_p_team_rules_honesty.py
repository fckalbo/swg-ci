"""W4-P r2: team-rules API honesty — stored, not enforced (WF-050); appeal expires_at pin."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
from bson import ObjectId

from sidecar.app import admin_appeals, config, database, rule_expiry
from sidecar.app.auth import get_tenant_key
from sidecar.app.identity import team_rules
from sidecar.app.models import AppealIdRequest
from sidecar.tests.test_rule_expiry import APP_TENANT, _SetRedis, _principal


class _FakeKvRedis:
    def __init__(self) -> None:
        self._kv: dict[str, str] = {}

    async def get(self, key: str):
        return self._kv.get(key)

    async def set(self, key: str, value: str):
        self._kv[key] = value


@pytest.fixture
def redis(monkeypatch: pytest.MonkeyPatch):
    r = _SetRedis()
    monkeypatch.setattr(database, "redis_client", r)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "EDGE_POLICY_ENABLED", False)
    return r


@pytest.mark.asyncio
async def test_list_rules_returns_enforced_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(team_rules.database, "redis_client", _FakeKvRedis())
    out = await team_rules.list_rules("global")
    assert out["enforced"] is False
    honesty = str(out["honesty"]).lower()
    assert "not applied" in honesty or "not enforced" in honesty


@pytest.mark.asyncio
async def test_upsert_rule_returns_enforced_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(team_rules.database, "redis_client", _FakeKvRedis())
    out = await team_rules.upsert_rule(
        tenant_id="global",
        group="finance",
        action="monitor",
        note="for reporting later",
        actor="tester",
    )
    assert out["ok"] is True
    assert out["enforced"] is False
    assert out["rule"]["group"] == "finance"
    listed = await team_rules.list_rules("global")
    assert listed["count"] == 1
    assert listed["enforced"] is False


@pytest.mark.asyncio
async def test_appeal_approve_response_includes_expires_at(monkeypatch: pytest.MonkeyPatch, redis) -> None:
    """Pin V-06: response expires_at = utc_now + APPEAL_DEFAULT_EXPIRY (admin_appeals.py:166-168, rule_expiry.py:139-140)."""
    oid = ObjectId()
    doc = {
        "_id": oid,
        "status": "pending",
        "tenant_id": APP_TENANT,
        "wildcard_pattern": "*.temp.example",
    }

    class _Appeals:
        async def find_one(self, q):
            return None

        async def find_one_and_update(self, q, update, return_document=None):
            return dict(doc)

        async def update_one(self, *_a, **_k):
            return MagicMock()

    monkeypatch.setattr(admin_appeals, "_require_appeals_coll", lambda: None)
    monkeypatch.setattr(database, "appeals_collection", _Appeals())
    monkeypatch.setattr(database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(admin_appeals, "_audit", AsyncMock())
    await redis.sadd(get_tenant_key("swg:suggested_wildcards", tenant_id=APP_TENANT), "*.temp.example")

    fixed_now = datetime(2026, 3, 10, 8, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: fixed_now)

    result = await admin_appeals.appeals_approve(AppealIdRequest(appeal_id=str(oid)), _principal())
    expected = (fixed_now + rule_expiry.APPEAL_DEFAULT_EXPIRY).isoformat()
    assert result["expires_at"] == expected
    assert rule_expiry.APPEAL_DEFAULT_EXPIRY == timedelta(days=7)
