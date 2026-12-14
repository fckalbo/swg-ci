"""W2-D: every Activity writer sets ``decided_by``; Lite block-list has ``ai_used=false``."""

from __future__ import annotations

import pytest

from sidecar.app import classifier_io, config, database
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


@pytest.fixture
def activity_env(monkeypatch: pytest.MonkeyPatch):
    mongo = _MemMongo()
    redis = ClockRedis()
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(database, "redis_client", redis)
    monkeypatch.setattr(classifier_io, "ensure_mongo_log_flusher", lambda: None)

    async def _direct(doc):
        mongo.docs.append(doc)

    monkeypatch.setattr(classifier_io, "_enqueue_mongo_doc", _direct)
    set_identity_context("global", "u1")
    return mongo, redis


@pytest.mark.asyncio
async def test_block_list_writer_sets_decided_by_and_ai_used_false(activity_env, monkeypatch):
    mongo, _ = activity_env
    monkeypatch.setattr(config, "SWG_ML_DISABLED", True)
    await classifier_io.log_request(
        "https://evil.example/",
        1.0,
        1.0,
        1.0,
        "block",
        client_ip="10.1.1.1",
        reason="blocklisted",
        decided_by="block_list",
        ai_used=False,
        skip_dedup=True,
    )
    assert len(mongo.docs) == 1
    assert mongo.docs[0]["decided_by"] == "block_list"
    assert mongo.docs[0]["ai_used"] is False


@pytest.mark.asyncio
async def test_allow_list_writer_sets_decided_by(activity_env):
    mongo, _ = activity_env
    await classifier_io.log_request(
        "https://ok.example/",
        0.0,
        None,
        0.0,
        "allow",
        client_ip="10.1.1.2",
        reason="whitelist",
        decided_by="allow_list",
        ai_used=False,
        skip_dedup=True,
    )
    assert mongo.docs[0]["decided_by"] == "allow_list"


@pytest.mark.asyncio
async def test_ai_writer_sets_ai_used_true(activity_env):
    mongo, _ = activity_env
    await classifier_io.log_request(
        "https://ai.example/",
        0.9,
        0.9,
        0.9,
        "block",
        client_ip="10.1.1.3",
        decided_by="ai",
        ai_used=True,
        skip_dedup=True,
    )
    assert mongo.docs[0]["decided_by"] == "ai"
    assert mongo.docs[0]["ai_used"] is True


@pytest.mark.asyncio
async def test_connect_policy_and_port_refused_writers(activity_env):
    mongo, _ = activity_env
    await classifier_io.log_request(
        "https://h.example:22",
        None,
        None,
        None,
        "block",
        client_ip="10.1.1.4",
        reason="port not allowed",
        decided_by="port_refused",
        ai_used=False,
        skip_dedup=True,
    )
    await classifier_io.log_request(
        "https://10.0.0.9:443",
        None,
        None,
        None,
        "block",
        client_ip="10.1.1.5",
        reason="IP address destination",
        decided_by="connect_policy",
        ai_used=False,
        skip_dedup=True,
    )
    assert {d["decided_by"] for d in mongo.docs} == {"port_refused", "connect_policy"}
