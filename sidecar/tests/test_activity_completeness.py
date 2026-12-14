"""W2-D F-097: 21 mixed requests → 21 rows; 1 s duplicates collapse with dup_count."""

from __future__ import annotations

import pytest

from sidecar.app import classifier_io, database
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
async def test_twenty_one_mixed_requests_give_twenty_one_rows(monkeypatch):
    mongo = _MemMongo()
    redis = ClockRedis()
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(database, "redis_client", redis)
    monkeypatch.setattr(classifier_io, "ensure_mongo_log_flusher", lambda: None)

    async def _direct(doc):
        mongo.docs.append(doc)

    monkeypatch.setattr(classifier_io, "_enqueue_mongo_doc", _direct)
    set_identity_context("global", "yacine")

    for i in range(21):
        redis.advance(2.0)  # outside the 1 s dedup window
        await classifier_io.log_request(
            f"https://host{i}.example/",
            0.1,
            None,
            0.1,
            "allow" if i % 2 == 0 else "block",
            client_ip=f"10.2.0.{i}",
            decided_by="allow_list" if i % 2 == 0 else "block_list",
            ai_used=False,
        )
    assert len(mongo.docs) == 21


@pytest.mark.asyncio
async def test_repeats_within_one_second_give_one_row_with_dup_count(monkeypatch):
    mongo = _MemMongo()
    redis = ClockRedis()
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(database, "redis_client", redis)
    monkeypatch.setattr(classifier_io, "ensure_mongo_log_flusher", lambda: None)

    async def _direct(doc):
        mongo.docs.append(doc)

    monkeypatch.setattr(classifier_io, "_enqueue_mongo_doc", _direct)
    set_identity_context("global", "yacine")

    for _ in range(3):
        await classifier_io.log_request(
            "https://repeat.example/",
            0.0,
            None,
            0.0,
            "allow",
            client_ip="10.9.9.9",
            decided_by="allow_list",
            ai_used=False,
        )
    assert len(mongo.docs) == 1
    assert mongo.docs[0]["dup_count"] == 3
