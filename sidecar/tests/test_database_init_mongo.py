"""Cover init_mongo index setup with a fake Motor client (no real MongoDB)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import database as db


@pytest.mark.asyncio
async def test_init_mongo_sets_collections_and_indexes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify init mongo sets collections and indexes."""
    saved = {
        "mongo_client": db.mongo_client,
        "mongo_collection": db.mongo_collection,
        "admin_audit_collection": db.admin_audit_collection,
        "admin_audit_meta_collection": db.admin_audit_meta_collection,
        "script_executions_collection": db.script_executions_collection,
        "admin_users_collection": db.admin_users_collection,
        "user_preferences_collection": db.user_preferences_collection,
        "backups_meta_collection": db.backups_meta_collection,
        "acknowledged_logs_collection": db.acknowledged_logs_collection,
    }

    def make_coll() -> MagicMock:
        c = MagicMock()
        c.create_index = AsyncMock()
        return c

    cols: dict[str, MagicMock] = {}

    class FakeDB:
        def __getitem__(self, name: str) -> MagicMock:
            if name not in cols:
                cols[name] = make_coll()
            return cols[name]

    fake_db = FakeDB()

    class FakeMongoClient:
        admin = MagicMock(command=AsyncMock())

        def __getitem__(self, name: str):
            assert name == "swg"
            return fake_db

    fake_client = FakeMongoClient()

    import motor.motor_asyncio as motor_aio

    monkeypatch.setattr(motor_aio, "AsyncIOMotorClient", MagicMock(return_value=fake_client))
    monkeypatch.setattr(
        "sidecar.app.rbi.migrations.migrate_legacy_rbi_session_ids",
        AsyncMock(return_value=0),
    )

    try:
        await db.init_mongo()
        assert db.mongo_client is fake_client
        assert "requests" in cols
        assert cols["admin_audit"].create_index.await_count >= 2
        assert cols["admin_users"].create_index.await_count >= 1
        # W4-RO r2: refusal store TTL + unique hourly rate_limited key.
        assert "pilot_enroll_refusals" in cols
        refusals = cols["pilot_enroll_refusals"]
        assert refusals.create_index.await_count >= 1
        create_calls = refusals.create_index.await_args_list
        ttl_ok = False
        unique_ok = False
        for call in create_calls:
            args = call.args or ()
            kwargs = call.kwargs or {}
            keys = args[0] if args else kwargs.get("keys")
            key_fields = []
            if isinstance(keys, list):
                key_fields = [k for k, _d in keys]
            elif isinstance(keys, str):
                key_fields = [keys]
            if key_fields == ["expires_at"] and int(kwargs.get("expireAfterSeconds", -1)) == 0:
                ttl_ok = True
            if key_fields == ["tenant_id", "reason", "source_ip", "window_start"] and kwargs.get(
                "unique"
            ):
                unique_ok = True
        assert ttl_ok, "pilot_enroll_refusals must have TTL index on expires_at (expireAfterSeconds=0)"
        assert unique_ok, (
            "pilot_enroll_refusals must have unique index on "
            "(tenant_id, reason, source_ip, window_start)"
        )
    finally:
        for k, v in saved.items():
            setattr(db, k, v)
