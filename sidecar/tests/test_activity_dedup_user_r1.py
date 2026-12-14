"""W2-D fix round 1: dedup key includes resolved user; connect_policy ai_used from decision."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from sidecar.app import classifier_io, database, traffic_scoring
from sidecar.app.auth import set_identity_context
from sidecar.tests.coalesce_fakes import ClockRedis


class _MemMongo:
    def __init__(self) -> None:
        self.docs: list[dict] = []

    async def insert_many(self, docs):
        self.docs.extend(docs)

    async def insert_one(self, doc):
        self.docs.append(doc)

    async def find_one_and_update(self, query, update, sort=None):
        for d in reversed(self.docs):
            if all(d.get(k) == v for k, v in query.items()):
                d.update(update.get("$set") or {})
                return d
        return None


@pytest.mark.asyncio
async def test_two_users_same_address_are_not_merged(monkeypatch):
    mongo = _MemMongo()
    redis = ClockRedis()
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(database, "redis_client", redis)
    monkeypatch.setattr(classifier_io, "ensure_mongo_log_flusher", lambda: None)

    async def _direct(doc):
        mongo.docs.append(doc)

    monkeypatch.setattr(classifier_io, "_enqueue_mongo_doc", _direct)

    async def attach(*, tenant_id, jwt_sub, client_ip):
        return {
            "user_id": jwt_sub,
            "client_ip": client_ip,
            "device_id": None,
            "source_hostname": None,
            "os_user": None,
            "classifier_sub": None,
        }

    monkeypatch.setattr(
        "sidecar.app.policy.source_identity.attach_source_fields",
        attach,
    )

    set_identity_context("global", "alice")
    await classifier_io.log_request(
        "https://shared.example/",
        0.0,
        None,
        0.0,
        "block",
        user_id="alice",
        client_ip="10.1.1.1",
        decided_by="block_list",
        ai_used=False,
    )
    set_identity_context("global", "bob")
    await classifier_io.log_request(
        "https://shared.example/",
        0.0,
        None,
        0.0,
        "block",
        user_id="bob",
        client_ip="10.1.1.1",
        decided_by="block_list",
        ai_used=False,
    )
    assert len(mongo.docs) == 2
    users = {d["user_id"] for d in mongo.docs}
    assert users == {"alice", "bob"}


@pytest.mark.asyncio
async def test_connect_policy_ai_used_from_decision_not_edge_guess(monkeypatch):
    captured: dict = {}

    async def fake_log(**kwargs):
        captured.update(kwargs)

    monkeypatch.setattr(traffic_scoring, "log_and_update_wildcard", fake_log)

    class _Dec:
        action = "inspect"
        is_ip = False

    from sidecar.app import connect_policy

    monkeypatch.setattr(connect_policy, "evaluate", AsyncMock(return_value=_Dec()))
    monkeypatch.setattr(connect_policy, "audit_reason", lambda _d: "connect_tunnel")
    monkeypatch.setattr(traffic_scoring, "connect_policy_bypass_reason", AsyncMock(return_value=None))
    monkeypatch.setattr(traffic_scoring, "lookup_cached_final_score", AsyncMock(return_value=None))

    class _Clf:
        async def call_triton(self, *_a, **_k):
            return 0.91

    monkeypatch.setattr("sidecar.app.policy.deps.get_classifier_facade", lambda: _Clf())
    monkeypatch.setattr(
        "sidecar.app.policy.service.PolicyService.write_cache",
        AsyncMock(),
    )

    await traffic_scoring.log_connect_tunnel_audit(
        url="https://tunnel.example:443",
        verdict="allow",
        ja3_hash=None,
        user_id="u",
        client_ip="10.0.0.2",
        channel="web",
        tenant_id="global",
    )
    assert captured.get("decided_by") == "connect_policy"
    assert captured.get("ai_used") is False
    assert captured.get("edge") == 0.91
