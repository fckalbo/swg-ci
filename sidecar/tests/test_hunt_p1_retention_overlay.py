"""BE-02 (broken hunt 2026-12-21): Settings > Retention must be the value in force everywhere.

Before the fix the PUT saved ``swg:retention_settings`` in Redis and ``setattr``-ed ``config`` in
the one gunicorn process that answered. Nothing read the overlay at start or in any other process,
so the traffic janitor (leader), the admin sign-in log TTL index and the DLP evidence lifecycle kept
the install values while the page showed the saved ones.

A "worker" here is simulated by resetting ``config`` to the install value after the save: that is
what every other process (and every process after a restart) holds.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from sidecar.app import config, database, retention_settings
from sidecar.app.auth import Identity
from sidecar.app.workers import traffic_janitor
from sidecar.tests.conftest import FakeRedis

KEY = "swg:retention_settings"
DAY = 86400
ADMIN = Identity(user_id="karim", tenant_id="global", claims={}, roles=["admin"])


class _Cursor:
    def __init__(self, docs: list[dict]) -> None:
        self._docs = docs

    def limit(self, _n: int) -> "_Cursor":
        return self

    def __aiter__(self):
        self._it = iter(self._docs)
        return self

    async def __anext__(self):
        try:
            return next(self._it)
        except StopIteration:
            raise StopAsyncIteration from None


class _AuthLog:
    """``admin_auth_log`` with one TTL index on ``timestamp``; collMod goes through ``database.command``."""

    name = "admin_auth_log"

    def __init__(self, ttl_days: int | None, *, collmod_fails: bool = False) -> None:
        self.ttl = None if ttl_days is None else ttl_days * DAY
        self.collmod_fails = collmod_fails
        self.commands: list[tuple[tuple, dict]] = []
        self.created: list[tuple[Any, dict]] = []
        self.dropped: list[str] = []
        self.database = MagicMock()
        self.database.command = AsyncMock(side_effect=self._command)

    async def _command(self, *args: Any, **kwargs: Any) -> dict:
        self.commands.append((args, kwargs))
        if self.collmod_fails:
            raise RuntimeError("mongo down")
        if args and args[0] == "collMod":
            self.ttl = int(kwargs["index"]["expireAfterSeconds"])
        return {"ok": 1}

    async def list_indexes(self):
        yield {"name": "_id_", "key": {"_id": 1}}
        if self.ttl is not None:
            yield {"name": "timestamp_1", "key": {"timestamp": -1}, "expireAfterSeconds": self.ttl}

    async def create_index(self, keys: Any, **kwargs: Any) -> str:
        self.created.append((keys, kwargs))
        self.ttl = int(kwargs["expireAfterSeconds"])
        return kwargs.get("name") or "x"

    async def drop_index(self, name: str) -> None:
        self.dropped.append(name)
        self.ttl = None


class _Requests:
    """``requests`` collection: records the janitor's cutoff."""

    def __init__(self, auth_log: _AuthLog) -> None:
        self.cutoffs: list[datetime] = []
        self.database = {"admin_auth_log": auth_log}
        self.delete_many = AsyncMock(return_value=MagicMock(deleted_count=0))

    def find(self, filt: dict, _proj: dict) -> _Cursor:
        self.cutoffs.append(filt["timestamp"]["$lt"])
        return _Cursor([])


@pytest.fixture
def r(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    fake = FakeRedis()
    monkeypatch.setattr(database, "redis_client", fake)
    # Install values (env defaults) every process starts with.
    monkeypatch.setattr(config, "TRAFFIC_RETENTION_DAYS", 30)
    monkeypatch.setattr(config, "ADMIN_AUTH_LOG_RETENTION_DAYS", 365)
    monkeypatch.setattr(config, "DLP_EVIDENCE_RETENTION_DAYS", 30)
    monkeypatch.delenv("DLP_EVIDENCE_RETENTION_DAYS", raising=False)
    return fake


@pytest.fixture
def mongo(monkeypatch: pytest.MonkeyPatch) -> _Requests:
    auth_log = _AuthLog(ttl_days=365)
    reqs = _Requests(auth_log)
    monkeypatch.setattr(database, "mongo_collection", reqs)
    return reqs


def _as_other_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every other process (and this one after a restart) holds only the install values."""
    monkeypatch.setattr(config, "TRAFFIC_RETENTION_DAYS", 30)
    monkeypatch.setattr(config, "ADMIN_AUTH_LOG_RETENTION_DAYS", 365)
    monkeypatch.setattr(config, "DLP_EVIDENCE_RETENTION_DAYS", 30)


async def _run_janitor_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database, "background_leader", True)
    monkeypatch.setattr(database, "sleep_with_leader_check", AsyncMock(return_value=False))
    await traffic_janitor.traffic_janitor_task()


def _days_ago(cutoff: datetime) -> float:
    return (datetime.now(timezone.utc) - cutoff) / timedelta(days=1)


# ---------------------------------------------------------------- activity: traffic janitor


@pytest.mark.asyncio
async def test_value_saved_in_one_worker_is_used_by_the_janitor_in_another(
    r: FakeRedis, mongo: _Requests, monkeypatch: pytest.MonkeyPatch
) -> None:
    await retention_settings.put_retention(retention_settings.RetentionPutBody(activity=365), ADMIN)
    _as_other_worker(monkeypatch)

    await _run_janitor_once(monkeypatch)

    assert len(mongo.cutoffs) == 1
    assert 364.9 < _days_ago(mongo.cutoffs[0]) < 365.1, "janitor must delete after 365 days, not 30"


@pytest.mark.asyncio
async def test_saved_value_survives_a_restart(r: FakeRedis, mongo: _Requests, monkeypatch: pytest.MonkeyPatch) -> None:
    await r.set(KEY, json.dumps({"activity": 90}))  # saved before the restart
    _as_other_worker(monkeypatch)

    await _run_janitor_once(monkeypatch)
    got = await retention_settings.get_retention(ADMIN)

    assert 89.9 < _days_ago(mongo.cutoffs[0]) < 90.1
    stores = {s["id"]: s for s in got["stores"]}
    assert stores["activity"]["days"] == 90
    assert stores["activity"]["in_force_days"] == 90


@pytest.mark.asyncio
async def test_janitor_deletes_nothing_when_the_saved_value_cannot_be_read(
    r: FakeRedis, mongo: _Requests, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Redis down: falling back to the install value (30) would delete what the admin kept (365)."""
    monkeypatch.setattr(r, "get", AsyncMock(side_effect=ConnectionError("redis down")))

    await _run_janitor_once(monkeypatch)

    assert mongo.cutoffs == []
    mongo.delete_many.assert_not_awaited()


@pytest.mark.asyncio
async def test_put_refuses_when_the_saved_values_cannot_be_read(r: FakeRedis, monkeypatch: pytest.MonkeyPatch) -> None:
    """A failed read must not save ``{activity}`` over the other saved values."""
    await r.set(KEY, json.dumps({"logs": 90, "evidence": 10}))
    monkeypatch.setattr(r, "get", AsyncMock(side_effect=ConnectionError("redis down")))

    with pytest.raises(HTTPException) as exc:
        await retention_settings.put_retention(retention_settings.RetentionPutBody(activity=45), ADMIN)

    assert exc.value.status_code == 503
    assert json.loads(r.kv[KEY]) == {"logs": 90, "evidence": 10}


@pytest.mark.asyncio
async def test_put_does_not_change_this_process_config(r: FakeRedis, mongo: _Requests) -> None:
    """The overlay is read at use time; the install value in ``config`` stays the install value."""
    await retention_settings.put_retention(retention_settings.RetentionPutBody(activity=45), ADMIN)
    assert config.TRAFFIC_RETENTION_DAYS == 30


# ---------------------------------------------------------------- logs: admin sign-in TTL index


@pytest.mark.asyncio
async def test_put_logs_updates_the_ttl_index_with_collmod(r: FakeRedis, mongo: _Requests) -> None:
    auth_log = mongo.database["admin_auth_log"]

    out = await retention_settings.put_retention(retention_settings.RetentionPutBody(logs=90), ADMIN)

    assert (("collMod", "admin_auth_log"), {"index": {"name": "timestamp_1", "expireAfterSeconds": 90 * DAY}}) in [
        (a[:2], k) for a, k in auth_log.commands
    ]
    assert auth_log.ttl == 90 * DAY
    assert auth_log.dropped == []
    stores = {s["id"]: s for s in out["stores"]}
    assert stores["logs"]["in_force_days"] == 90


@pytest.mark.asyncio
async def test_start_applies_the_saved_logs_value_to_the_ttl_index(
    r: FakeRedis, mongo: _Requests, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Restart: the index is moved to the saved value, not left at (or reset to) the install value."""
    await r.set(KEY, json.dumps({"logs": 120}))
    _as_other_worker(monkeypatch)

    await retention_settings.apply_retention_overlay_at_start()

    assert mongo.database["admin_auth_log"].ttl == 120 * DAY


@pytest.mark.asyncio
async def test_ensure_ttl_index_changes_a_ttl_with_collmod_not_drop(r: FakeRedis) -> None:
    """A changed TTL is a collMod: no window without the index, no index rebuild."""
    coll = _AuthLog(ttl_days=365)

    await database.ensure_ttl_index(coll, keys=[("timestamp", -1)], expire_after_seconds=30 * DAY, name="timestamp_1")

    assert coll.dropped == []
    assert coll.created == []
    assert coll.ttl == 30 * DAY


@pytest.mark.asyncio
async def test_get_shows_the_index_value_when_the_index_was_not_updated(
    r: FakeRedis, mongo: _Requests
) -> None:
    """Saved 90, index still 365 (collMod failed): the page must not claim 90 is in force."""
    await r.set(KEY, json.dumps({"logs": 90}))

    got = await retention_settings.get_retention(ADMIN)

    logs = {s["id"]: s for s in got["stores"]}["logs"]
    assert logs["days"] == 90
    assert logs["in_force_days"] == 365
    assert "365" in logs["status"]


@pytest.mark.asyncio
async def test_get_refuses_when_the_saved_values_cannot_be_read(r: FakeRedis, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(r, "get", AsyncMock(side_effect=ConnectionError("redis down")))
    with pytest.raises(HTTPException) as exc:
        await retention_settings.get_retention(ADMIN)
    assert exc.value.status_code == 503


# ---------------------------------------------------------------- evidence: MinIO lifecycle


class _Minio:
    def __init__(self) -> None:
        self.lifecycles: list[Any] = []
        self.puts: list[str] = []

    def bucket_exists(self, _b: str) -> bool:
        return True

    def make_bucket(self, _b: str) -> None:  # pragma: no cover - bucket exists
        pass

    def set_bucket_lifecycle(self, _b: str, cfg: Any) -> None:
        self.lifecycles.append(cfg)

    def put_object(self, _b: str, key: str, *_a: Any, **_k: Any) -> None:
        self.puts.append(key)


@pytest.fixture
def minio(monkeypatch: pytest.MonkeyPatch) -> _Minio:
    from sidecar.app.dlp import evidence_store

    client = _Minio()
    monkeypatch.setenv("DLP_EVIDENCE_MINIO_ENDPOINT", "minio-evidence:9000")
    monkeypatch.setattr(evidence_store, "_minio_client", lambda: client)
    monkeypatch.setattr(evidence_store, "_lifecycle_applied", set())
    return client


@pytest.mark.asyncio
async def test_evidence_lifecycle_uses_the_saved_value(r: FakeRedis, minio: _Minio) -> None:
    from sidecar.app.dlp import evidence_store

    await r.set(KEY, json.dumps({"evidence": 10}))

    uri = await evidence_store.put_evidence_blob(tenant_id="global", correlation_id="c1", payload=b"{}")

    assert uri == "s3://swg-dlp-evidence/global/c1"
    assert [cfg.rules[0].expiration.days for cfg in minio.lifecycles] == [10]


@pytest.mark.asyncio
async def test_evidence_lifecycle_follows_a_change(r: FakeRedis, minio: _Minio) -> None:
    from sidecar.app.dlp import evidence_store

    await evidence_store.put_evidence_blob(tenant_id="global", correlation_id="c1", payload=b"{}")
    await r.set(KEY, json.dumps({"evidence": 7}))
    await evidence_store.put_evidence_blob(tenant_id="global", correlation_id="c2", payload=b"{}")

    assert [cfg.rules[0].expiration.days for cfg in minio.lifecycles] == [30, 7]


@pytest.mark.asyncio
async def test_evidence_lifecycle_left_alone_when_the_saved_value_cannot_be_read(
    r: FakeRedis, minio: _Minio, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unreadable overlay: store the evidence, do not reset the bucket rule to the install value."""
    from sidecar.app.dlp import evidence_store

    monkeypatch.setattr(r, "get", AsyncMock(side_effect=ConnectionError("redis down")))

    uri = await evidence_store.put_evidence_blob(tenant_id="global", correlation_id="c1", payload=b"{}")

    assert uri is not None
    assert minio.puts == ["global/c1"]
    assert minio.lifecycles == []


# ---------------------------------------------------------------- other readers of activity days


@pytest.mark.asyncio
async def test_reports_use_the_saved_activity_value(r: FakeRedis) -> None:
    from sidecar.app.reporting import routes as reporting_routes

    await r.set(KEY, json.dumps({"activity": 365}))

    out = await reporting_routes.retention_check(period="yearly", principal=ADMIN)

    assert out["data_retention_days"] == 365
    assert out["hard_blocked"] is False


@pytest.mark.asyncio
async def test_activity_range_limit_uses_the_saved_value(r: FakeRedis) -> None:
    from sidecar.app import metrics_api

    await r.set(KEY, json.dumps({"activity": 90}))
    days = await retention_settings.activity_days_for_reads()
    start = (datetime.now(timezone.utc) - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")

    since, _until, _f, _t = metrics_api._traffic_window(hours=24, from_ts=start, to_ts=None, retention_days=days)

    assert days == 90
    assert _days_ago(since) > 59
