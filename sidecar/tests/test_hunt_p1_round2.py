"""Round 2 of hunt-p1-sidecar (review hunt-p1-sidecar-review-cursor.md).

1. P2: removing a wildcard (admin, rule expiry, learner janitor) is one WATCH/MULTI with the bases
   replace: a swap that fails leaves the wildcard and its base both in place (consistent, retryable).
2. P2: a MinIO lifecycle rule that cannot be applied is recorded and shown, never claimed in force;
   it is retried on the next evidence write or janitor run; the evidence itself is still stored.
3. P3: a saved retention value above 3650 is invalid like one below 1.
4. P3: a start-up ``WildcardBasesSyncConflict`` is retried with backoff, never dropped.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import redis.exceptions
from fastapi import HTTPException
from prometheus_client import REGISTRY

from sidecar.app import admin_wildcards, config, database, retention_settings
from sidecar.app.auth import Identity, get_tenant_key
from sidecar.app.models import DomainRequest
from sidecar.app.policy import repository
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_hunt_p1_retention_overlay import (
    ADMIN,
    KEY,
    _AuthLog,
    _Minio,
    _Requests,
    _days_ago,
    _run_janitor_once,
)

T = "global"
AW = get_tenant_key("swg:active_wildcards", tenant_id=T)
AB = get_tenant_key("swg:active_wildcard_bases", tenant_id=T)
WM = get_tenant_key("swg:wildcard_meta", tenant_id=T)


@pytest.fixture
def r(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    fake = FakeRedis()
    monkeypatch.setattr(database, "redis_client", fake)
    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "EDGE_POLICY_ENABLED", False)
    monkeypatch.setattr(config, "TRAFFIC_RETENTION_DAYS", 30)
    monkeypatch.setattr(config, "ADMIN_AUTH_LOG_RETENTION_DAYS", 365)
    monkeypatch.setattr(config, "DLP_EVIDENCE_RETENTION_DAYS", 30)
    monkeypatch.delenv("DLP_EVIDENCE_RETENTION_DAYS", raising=False)
    monkeypatch.setattr(admin_wildcards, "_audit", AsyncMock())
    return fake


def _break_swaps(r: FakeRedis, monkeypatch: pytest.MonkeyPatch):
    """Redis drops the connection at EXEC: a transaction applies nothing. Returns the undo."""
    real = r.pipeline

    def pipeline(*a: Any, **k: Any):
        p = real(*a, **k)

        async def lost(*_a: Any, **_k: Any):
            raise redis.exceptions.ConnectionError("connection lost at EXEC")

        p.execute = lost
        return p

    monkeypatch.setattr(r, "pipeline", pipeline)
    return lambda: monkeypatch.setattr(r, "pipeline", real)


async def _allowed(host: str) -> bool:
    return await repository.is_whitelisted(f"https://{host}/", tenant_id=T) is True


# ---------------------------------------------------------------- 1. remove is one transaction


@pytest.mark.asyncio
async def test_failed_remove_leaves_wildcard_and_base_together(r: FakeRedis, monkeypatch: pytest.MonkeyPatch) -> None:
    await r.sadd(AW, "*.gone.example")
    await r.sadd(AB, "gone.example")
    await r.hset(WM, "*.gone.example", "2026-12-01T00:00:00+00:00")
    heal = _break_swaps(r, monkeypatch)

    with pytest.raises(Exception):
        await admin_wildcards.wildcards_remove(DomainRequest(domain="*.gone.example"), _editor())

    # Nothing half-applied: the rule is still listed, so the admin can retry (no 404) ...
    assert r.sets[AW] == {"*.gone.example"}
    assert r.sets[AB] == {"gone.example"}
    assert "*.gone.example" in r.hashes[WM]

    heal()
    # ... and the retry removes both.
    await admin_wildcards.wildcards_remove(DomainRequest(domain="*.gone.example"), _editor())
    assert "*.gone.example" not in r.sets.get(AW, set())
    assert AB not in r.sets
    assert "*.gone.example" not in r.hashes.get(WM, {})
    assert not await _allowed("cdn.gone.example")


@pytest.mark.asyncio
async def test_remove_of_a_wildcard_not_active_is_404(r: FakeRedis) -> None:
    with pytest.raises(HTTPException) as exc:
        await admin_wildcards.wildcards_remove(DomainRequest(domain="*.never.example"), _editor())
    assert exc.value.status_code == 404


@pytest.mark.asyncio
async def test_failed_janitor_remove_leaves_wildcard_and_base_together(
    r: FakeRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sidecar.app.workers import learner

    old = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
    await r.sadd(AW, "*.old.example")
    await r.sadd(AB, "old.example")
    await r.hset(WM, "*.old.example", old)
    archived = MagicMock()
    archived.insert_one = AsyncMock()
    mongo = MagicMock()
    mongo.database = {"archived_wildcards": archived}
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(database, "background_leader", True)
    monkeypatch.setattr(database, "sleep_with_leader_check", AsyncMock(side_effect=[True, False]))
    _break_swaps(r, monkeypatch)

    await learner.janitor_task()

    assert r.sets[AW] == {"*.old.example"}
    assert r.sets[AB] == {"old.example"}
    assert "*.old.example" in r.hashes[WM]
    archived.insert_one.assert_not_awaited()


def _editor() -> Identity:
    return Identity(user_id="editor", tenant_id=T, claims={}, roles=["admin", "policy_editor"])


# ---------------------------------------------------------------- 2. evidence lifecycle failure


class _FailingMinio(_Minio):
    def __init__(self) -> None:
        super().__init__()
        self.fail = True

    def set_bucket_lifecycle(self, b: str, cfg: Any) -> None:
        if self.fail:
            raise RuntimeError("AccessDenied: lifecycle not allowed")
        super().set_bucket_lifecycle(b, cfg)


@pytest.fixture
def minio(monkeypatch: pytest.MonkeyPatch) -> _FailingMinio:
    from sidecar.app.dlp import evidence_store

    client = _FailingMinio()
    monkeypatch.setenv("DLP_EVIDENCE_MINIO_ENDPOINT", "minio-evidence:9000")
    monkeypatch.setattr(evidence_store, "_minio_client", lambda: client)
    monkeypatch.setattr(evidence_store, "_lifecycle_applied", set())
    return client


@pytest.fixture
def mongo(monkeypatch: pytest.MonkeyPatch) -> _Requests:
    reqs = _Requests(_AuthLog(ttl_days=365))
    monkeypatch.setattr(database, "mongo_collection", reqs)
    return reqs


def _failures() -> float:
    return REGISTRY.get_sample_value("swg_dlp_evidence_lifecycle_failures_total") or 0.0


async def _evidence_store_row() -> dict:
    got = await retention_settings.get_retention(ADMIN)
    return {s["id"]: s for s in got["stores"]}["evidence"]


@pytest.mark.asyncio
async def test_lifecycle_failure_keeps_evidence_and_is_shown_not_claimed(
    r: FakeRedis, minio: _FailingMinio, mongo: _Requests
) -> None:
    from sidecar.app.dlp import evidence_store

    await r.set(KEY, json.dumps({"evidence": 10}))
    before = _failures()

    uri = await evidence_store.put_evidence_blob(tenant_id="global", correlation_id="c1", payload=b"{}")

    assert uri == "s3://swg-dlp-evidence/global/c1"  # evidence never lost
    assert minio.puts == ["global/c1"]
    assert _failures() == before + 1
    row = await _evidence_store_row()
    assert row["status"].startswith("Evidence expiry not applied:")
    assert "AccessDenied" in row["status"]
    assert row["in_force_days"] is None


@pytest.mark.asyncio
async def test_lifecycle_failure_is_retried_on_the_next_write(
    r: FakeRedis, minio: _FailingMinio, mongo: _Requests
) -> None:
    from sidecar.app.dlp import evidence_store

    await r.set(KEY, json.dumps({"evidence": 10}))
    await evidence_store.put_evidence_blob(tenant_id="global", correlation_id="c1", payload=b"{}")
    minio.fail = False

    await evidence_store.put_evidence_blob(tenant_id="global", correlation_id="c2", payload=b"{}")

    assert [cfg.rules[0].expiration.days for cfg in minio.lifecycles] == [10]
    row = await _evidence_store_row()
    assert row["in_force_days"] == 10
    assert row["status"] == "10 days"


@pytest.mark.asyncio
async def test_lifecycle_failure_is_retried_by_the_janitor(
    r: FakeRedis, minio: _FailingMinio, mongo: _Requests, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sidecar.app.dlp import evidence_store

    await r.set(KEY, json.dumps({"evidence": 10}))
    await evidence_store.put_evidence_blob(tenant_id="global", correlation_id="c1", payload=b"{}")
    minio.fail = False

    await _run_janitor_once(monkeypatch)

    assert [cfg.rules[0].expiration.days for cfg in minio.lifecycles] == [10]
    assert (await _evidence_store_row())["in_force_days"] == 10


@pytest.mark.asyncio
async def test_saved_evidence_days_not_claimed_before_any_rule_was_set(
    r: FakeRedis, minio: _FailingMinio, mongo: _Requests
) -> None:
    await r.set(KEY, json.dumps({"evidence": 10}))
    row = await _evidence_store_row()
    assert row["days"] == 10
    assert row["in_force_days"] is None
    assert row["status"] != "10 days"
    assert "not set yet" in row["status"]


# ---------------------------------------------------------------- 3. values above 3650


@pytest.mark.asyncio
async def test_saved_value_above_3650_is_invalid_and_janitor_deletes_nothing(
    r: FakeRedis, mongo: _Requests, monkeypatch: pytest.MonkeyPatch
) -> None:
    await r.set(KEY, json.dumps({"activity": 5000}))

    with pytest.raises(retention_settings.RetentionOverlayUnreadable):
        await retention_settings.read_overlay()
    await _run_janitor_once(monkeypatch)

    assert mongo.cutoffs == []
    mongo.delete_many.assert_not_awaited()


@pytest.mark.asyncio
async def test_page_shows_an_out_of_range_value_as_invalid_and_it_can_be_saved_over(
    r: FakeRedis, mongo: _Requests, monkeypatch: pytest.MonkeyPatch
) -> None:
    await r.set(KEY, json.dumps({"activity": 5000, "logs": 0}))

    got = await retention_settings.get_retention(ADMIN)
    stores = {s["id"]: s for s in got["stores"]}
    assert stores["activity"]["in_force_days"] is None
    assert "invalid" in stores["activity"]["status"].lower()
    assert "5000" in stores["activity"]["status"]
    assert "invalid" in stores["logs"]["status"].lower()

    await retention_settings.put_retention(retention_settings.RetentionPutBody(activity=90, logs=120), ADMIN)
    await _run_janitor_once(monkeypatch)
    assert 89.9 < _days_ago(mongo.cutoffs[0]) < 90.1


# ---------------------------------------------------------------- 4. start-up conflict retried


def _conflict_once() -> tuple[dict, Any]:
    calls = {"n": 0}

    async def step() -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            raise database.WildcardBasesSyncConflict("wildcards kept changing")

    return calls, step


def _fast(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app import redis_startup

    monkeypatch.setattr(redis_startup, "RETRY_FIRST_SECONDS", 0.01)
    monkeypatch.setattr(redis_startup, "RETRY_MAX_SECONDS", 0.02)
    monkeypatch.setattr(database, "shutdown_event", asyncio.Event())
    monkeypatch.setattr(database, "redis_ping_problem", AsyncMock(return_value=None))
    return redis_startup


@pytest.mark.asyncio
async def test_start_up_conflict_inline_is_deferred_and_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    redis_startup = _fast(monkeypatch)
    calls, step = _conflict_once()
    steps = redis_startup.RedisStartup(redis_answered=True)

    await steps.run("wildcard bases sync", step)  # must not fail start-up
    assert [name for name, _ in steps.deferred] == ["wildcard bases sync"]
    await asyncio.wait_for(redis_startup.run_when_redis_answers(list(steps.deferred)), timeout=5)

    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_start_up_conflict_on_the_deferred_path_is_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    redis_startup = _fast(monkeypatch)
    calls, step = _conflict_once()

    await asyncio.wait_for(redis_startup.run_when_redis_answers([("wildcard bases sync", step)]), timeout=5)

    assert calls["n"] == 2
