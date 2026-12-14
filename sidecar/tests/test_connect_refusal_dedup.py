"""W2-D P3-3: identical CONNECT refusals within 60 s collapse with dup_count."""

from __future__ import annotations

import pytest

from sidecar.app import classifier_io, database
from sidecar.app.auth import set_identity_context
from sidecar.tests.coalesce_fakes import ClockRedis


class _MemMongo:
    def __init__(self) -> None:
        self.docs: list[dict] = []

    async def insert_one(self, doc):
        self.docs.append(doc)

    async def find_one_and_update(self, query, update, sort=None):
        for d in reversed(self.docs):
            if all(d.get(k) == v for k, v in query.items()):
                d.update(update.get("$set") or {})
                return d
        return None


@pytest.mark.asyncio
async def test_two_identical_refused_connects_within_60s_one_row_dup_count_2(monkeypatch):
    mongo = _MemMongo()
    redis = ClockRedis()
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(database, "redis_client", redis)
    monkeypatch.setattr(classifier_io, "ensure_mongo_log_flusher", lambda: None)

    async def _direct(doc):
        mongo.docs.append(doc)

    monkeypatch.setattr(classifier_io, "_enqueue_mongo_doc", _direct)
    set_identity_context("global", "u1")

    for _ in range(2):
        await classifier_io.log_request(
            "https://blocked.example:22",
            None,
            None,
            None,
            "block",
            client_ip="10.8.8.8",
            reason="port not allowed",
            decided_by="port_refused",
            ai_used=False,
            dedup_ttl_seconds=60,
        )
    assert len(mongo.docs) == 1
    assert mongo.docs[0]["dup_count"] == 2
    assert mongo.docs[0]["decided_by"] == "port_refused"
