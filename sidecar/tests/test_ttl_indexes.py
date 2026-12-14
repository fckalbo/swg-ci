"""W3-S1 F-037: TTL indexes with retention settings; idempotent vs non-TTL same key."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as db


@pytest.mark.asyncio
async def test_ttl_index_specs_match_retention_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each collection gets expireAfterSeconds from its retention setting (defaults in release notes)."""
    assert getattr(config_mod, "DLP_EVENTS_RETENTION_DAYS", None) == 365
    assert getattr(config_mod, "DLP_CASES_RETENTION_DAYS", None) == 365
    assert getattr(config_mod, "ADMIN_AUTH_LOG_RETENTION_DAYS", None) == 365
    assert getattr(config_mod, "SIEM_DEAD_LETTER_RETENTION_DAYS", None) == 30
    assert getattr(config_mod, "APPEALS_RETENTION_DAYS", None) == 180
    assert getattr(config_mod, "RBI_SESSIONS_RETENTION_DAYS", None) == 90

    specs = {
        "dlp_events": ("timestamp", 365 * 86400),
        "dlp_cases": ("updated_at", 365 * 86400),
        "admin_auth_log": ("timestamp", 365 * 86400),
        "siem_dead_letter": ("failed_at", 30 * 86400),
        "appeals": ("created_at", 180 * 86400),
        "rbi_sessions": ("created_at", 90 * 86400),
    }

    ttl_calls: list[tuple[str, Any, dict[str, Any]]] = []

    def make_coll(name: str) -> MagicMock:
        c = MagicMock(name=name)

        async def list_indexes():
            if False:
                yield {}

        async def create_index(keys, **kwargs):
            ttl_calls.append((name, keys, kwargs))
            return "ok"

        c.list_indexes = list_indexes
        c.create_index = create_index
        c.drop_index = AsyncMock()
        return c

    cols: dict[str, MagicMock] = {}

    class FakeDB:
        def __getitem__(self, name: str) -> MagicMock:
            if name not in cols:
                cols[name] = make_coll(name)
            return cols[name]

    class FakeMongoClient:
        admin = MagicMock(command=AsyncMock())

        def __getitem__(self, name: str):
            assert name == "swg"
            return FakeDB()

    import motor.motor_asyncio as motor_aio

    monkeypatch.setattr(motor_aio, "AsyncIOMotorClient", MagicMock(return_value=FakeMongoClient()))
    monkeypatch.setattr(
        "sidecar.app.rbi.migrations.migrate_legacy_rbi_session_ids",
        AsyncMock(return_value=0),
    )

    saved = {
        k: getattr(db, k)
        for k in (
            "mongo_client",
            "mongo_collection",
            "admin_audit_collection",
            "admin_audit_meta_collection",
            "script_executions_collection",
            "admin_users_collection",
            "user_preferences_collection",
            "backups_meta_collection",
            "acknowledged_logs_collection",
            "siem_dead_letter_collection",
            "dlp_events_collection",
            "dlp_cases_collection",
            "appeals_collection",
            "rbi_sessions_collection",
            "dlp_custom_rules_collection",
            "investigation_cases_collection",
        )
        if hasattr(db, k)
    }
    try:
        await db.init_mongo()
        for coll_name, (_field, seconds) in specs.items():
            matched = [
                (keys, kw)
                for name, keys, kw in ttl_calls
                if name == coll_name and kw.get("expireAfterSeconds") == seconds
            ]
            assert matched, f"missing TTL index on {coll_name} expire={seconds}: saw {ttl_calls}"
        admin_ttl = [
            (name, kw)
            for name, _keys, kw in ttl_calls
            if name == "admin_audit" and "expireAfterSeconds" in kw
        ]
        assert admin_ttl == [], f"admin trail must never expire: {admin_ttl}"
    finally:
        for k, v in saved.items():
            setattr(db, k, v)


@pytest.mark.asyncio
async def test_ensure_ttl_index_replaces_non_ttl_same_key(caplog: pytest.LogCaptureFixture) -> None:
    """Idempotent: an existing non-TTL index on the same key is dropped and recreated with TTL."""
    import logging

    ensure = getattr(db, "ensure_ttl_index", None)
    assert callable(ensure), "database.ensure_ttl_index must exist"

    coll = MagicMock()
    existing = {"name": "timestamp_1", "key": {"timestamp": -1}}

    async def list_indexes():
        yield existing

    coll.list_indexes = list_indexes
    coll.drop_index = AsyncMock()
    coll.create_index = AsyncMock(return_value="timestamp_1")

    with caplog.at_level(logging.INFO):
        await ensure(coll, keys=[("timestamp", -1)], expire_after_seconds=86400, name="timestamp_1")

    coll.drop_index.assert_awaited_once()
    coll.create_index.assert_awaited_once()
    kwargs = coll.create_index.await_args.kwargs
    assert kwargs.get("expireAfterSeconds") == 86400
    assert any("ttl" in r.getMessage().lower() for r in caplog.records)


@pytest.mark.asyncio
async def test_init_mongo_second_start_ttl_already_present_no_conflict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-037 P0: second start / upgrade with TTL already present must not IndexOptionsConflict."""
    from pymongo.errors import OperationFailure

    ttl_present = {
        "admin_auth_log": {
            "name": "timestamp_1",
            "key": {"timestamp": -1},
            "expireAfterSeconds": config_mod.ADMIN_AUTH_LOG_RETENTION_DAYS * 86400,
        },
        "siem_dead_letter": {
            "name": "failed_at_-1",
            "key": {"failed_at": -1},
            "expireAfterSeconds": config_mod.SIEM_DEAD_LETTER_RETENTION_DAYS * 86400,
        },
    }
    create_calls: list[tuple[str, Any, dict[str, Any]]] = []

    def make_coll(name: str) -> MagicMock:
        c = MagicMock(name=name)
        c.name = name

        async def list_indexes():
            if name in ttl_present:
                yield dict(ttl_present[name])
            return
            if False:  # pragma: no cover — keep async generator shape
                yield {}

        async def create_index(keys, **kwargs):
            create_calls.append((name, keys, kwargs))
            key_dict = (
                {keys: 1}
                if isinstance(keys, str)
                else dict(keys)
                if isinstance(keys, dict)
                else {str(f): int(d) for f, d in keys}
            )
            existing = ttl_present.get(name)
            if (
                existing
                and dict(existing["key"]) == key_dict
                and "expireAfterSeconds" not in kwargs
            ):
                raise OperationFailure(
                    "Index already exists with different options",
                    code=85,
                )
            return kwargs.get("name") or "ok"

        c.list_indexes = list_indexes
        c.create_index = create_index
        c.drop_index = AsyncMock()
        return c

    cols: dict[str, MagicMock] = {}

    class FakeDB:
        def __getitem__(self, name: str) -> MagicMock:
            if name not in cols:
                cols[name] = make_coll(name)
            return cols[name]

    class FakeMongoClient:
        admin = MagicMock(command=AsyncMock())

        def __getitem__(self, name: str):
            assert name == "swg"
            return FakeDB()

    import motor.motor_asyncio as motor_aio

    monkeypatch.setattr(motor_aio, "AsyncIOMotorClient", MagicMock(return_value=FakeMongoClient()))
    monkeypatch.setattr(
        "sidecar.app.rbi.migrations.migrate_legacy_rbi_session_ids",
        AsyncMock(return_value=0),
    )

    saved = {
        k: getattr(db, k)
        for k in (
            "mongo_client",
            "mongo_collection",
            "admin_audit_collection",
            "admin_audit_meta_collection",
            "script_executions_collection",
            "admin_users_collection",
            "user_preferences_collection",
            "backups_meta_collection",
            "acknowledged_logs_collection",
            "siem_dead_letter_collection",
            "dlp_events_collection",
            "dlp_cases_collection",
            "appeals_collection",
            "rbi_sessions_collection",
            "dlp_custom_rules_collection",
            "investigation_cases_collection",
        )
        if hasattr(db, k)
    }
    try:
        await db.init_mongo()
    finally:
        for k, v in saved.items():
            setattr(db, k, v)

    def _keys_match_ttl(name: str, keys: Any) -> bool:
        expected = dict(ttl_present[name]["key"])
        if isinstance(keys, str):
            return {keys: 1} == expected
        if isinstance(keys, dict):
            return dict(keys) == expected
        return {str(f): int(d) for f, d in keys} == expected

    conflicting = [
        (name, keys, kw)
        for name, keys, kw in create_calls
        if name in ttl_present
        and "expireAfterSeconds" not in kw
        and _keys_match_ttl(name, keys)
    ]
    assert conflicting == [], (
        "second start must not re-create admin_auth_log/siem_dead_letter without TTL "
        f"(IndexOptionsConflict): {conflicting}"
    )


@pytest.mark.asyncio
async def test_ensure_ttl_index_refuses_unique_index(caplog: pytest.LogCaptureFixture) -> None:
    """F-037 P2: refuse to drop a unique index that shares the TTL key pattern."""
    import logging

    ensure = getattr(db, "ensure_ttl_index", None)
    assert callable(ensure)

    coll = MagicMock()
    coll.name = "demo"

    async def list_indexes():
        yield {"name": "timestamp_-1", "key": {"timestamp": -1}, "unique": True}

    coll.list_indexes = list_indexes
    coll.drop_index = AsyncMock()
    coll.create_index = AsyncMock()

    with caplog.at_level(logging.ERROR):
        with pytest.raises((RuntimeError, ValueError)):
            await ensure(coll, keys=[("timestamp", -1)], expire_after_seconds=86400, name="timestamp_-1")

    coll.drop_index.assert_not_awaited()
    coll.create_index.assert_not_awaited()
    assert any("unique" in r.getMessage().lower() for r in caplog.records)


@pytest.mark.asyncio
async def test_ensure_ttl_index_refuses_id_index(caplog: pytest.LogCaptureFixture) -> None:
    """F-037 P2: refuse to drop the _id index."""
    import logging

    ensure = getattr(db, "ensure_ttl_index", None)
    assert callable(ensure)

    coll = MagicMock()
    coll.name = "demo"

    async def list_indexes():
        yield {"name": "_id_", "key": {"_id": 1}}

    coll.list_indexes = list_indexes
    coll.drop_index = AsyncMock()
    coll.create_index = AsyncMock()

    with caplog.at_level(logging.ERROR):
        with pytest.raises((RuntimeError, ValueError)):
            await ensure(coll, keys="_id", expire_after_seconds=86400, name="_id_")

    coll.drop_index.assert_not_awaited()
    coll.create_index.assert_not_awaited()
    assert any("_id" in r.getMessage().lower() for r in caplog.records)
