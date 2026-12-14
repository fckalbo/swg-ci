"""W3-K r5: the content workers start with a worker-scoped Mongo init.

The four content workers (dlp-engine, dlp-worker, saas-posture-worker, mail-engine) parse
attacker-supplied files and sign in with their own least-privilege Mongo accounts. The full
``database.init_mongo`` builds the appliance's indexes on about forty collections and runs the
RBI session migration (a find on ``rbi_sessions``: who opened which site in the remote
browser). A worker needs neither, so its account must not hold those grants, so its start must
not run them: ``database.init_mongo_worker`` connects and binds the collections only.

No real MongoDB: a fake Motor client records every call.
"""

from __future__ import annotations

import importlib
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import database as db

# Module globals init_mongo binds (collection handles and the client).
_HANDLE_NAMES = [n for n, v in vars(db).items() if n.endswith("_collection") and not callable(v)] + ["mongo_client"]


class _SpyCollection:
    """Any method call on a collection is recorded; none is allowed in the worker init."""

    def __init__(self, name: str, calls: list[tuple[str, str]]) -> None:
        self.name = name
        self._calls = calls

    def __getattr__(self, meth: str):
        def call(*_a, **_k):
            self._calls.append((self.name, meth))
            if meth == "find":
                cur = MagicMock()
                cur.to_list = AsyncMock(return_value=[])
                return cur

            async def done():
                return None

            return done()

        return call


class _SpyDB:
    def __init__(self, calls: list[tuple[str, str]]) -> None:
        self._calls = calls

    def __getitem__(self, name: str) -> _SpyCollection:
        return _SpyCollection(name, self._calls)

    def __getattr__(self, meth: str):
        # create_collection, command, list_collection_names ... on the database itself.
        def call(*_a, **_k):
            self._calls.append(("<db>", meth))

            async def done():
                return None

            return done()

        return call


class _SpyClient:
    def __init__(self, calls: list[tuple[str, str]]) -> None:
        self._calls = calls
        self.admin = MagicMock()
        self.admin.command = AsyncMock(return_value={"ok": 1})

    def __getitem__(self, name: str) -> _SpyDB:
        assert name == "swg"
        return _SpyDB(self._calls)


@pytest.fixture
def spy_client(monkeypatch: pytest.MonkeyPatch):
    import motor.motor_asyncio as motor_aio

    saved = {n: getattr(db, n) for n in _HANDLE_NAMES}
    calls: list[tuple[str, str]] = []
    client = _SpyClient(calls)
    ctor = MagicMock(return_value=client)
    monkeypatch.setattr(motor_aio, "AsyncIOMotorClient", ctor)
    migration = AsyncMock(return_value=0)
    monkeypatch.setattr("sidecar.app.rbi.migrations.migrate_legacy_rbi_session_ids", migration)
    try:
        yield client, calls, ctor, migration
    finally:
        for n, v in saved.items():
            setattr(db, n, v)


@pytest.mark.asyncio
async def test_worker_init_builds_no_index_and_runs_no_migration(spy_client) -> None:
    client, calls, ctor, migration = spy_client
    await db.init_mongo_worker()
    assert db.mongo_client is client
    client.admin.command.assert_awaited_once_with("ping")
    assert calls == [], f"the worker init must make no collection or database call, made {calls}"
    assert not any(m in ("create_index", "create_indexes") for _c, m in calls)
    assert not any(c == "rbi_sessions" for c, _m in calls), "the worker init must never touch rbi_sessions"
    migration.assert_not_awaited()
    ctor.assert_called_once()
    assert ctor.call_args.kwargs.get("tz_aware") is True


@pytest.mark.asyncio
async def test_worker_init_binds_the_same_collections_as_the_full_init(spy_client) -> None:
    """Worker code reads database.<name>_collection: the same handles, on the same collections."""
    _client, calls, _ctor, migration = spy_client
    await db.init_mongo()
    full = {n: getattr(getattr(db, n), "name", None) for n in _HANDLE_NAMES if n != "mongo_client"}
    assert any(m == "create_index" for _c, m in calls), "the full init still builds the indexes"
    migration.assert_awaited_once()
    for n in full:
        setattr(db, n, None)
    calls.clear()
    await db.init_mongo_worker()
    worker = {n: getattr(getattr(db, n), "name", None) for n in _HANDLE_NAMES if n != "mongo_client"}
    assert worker == full
    assert None not in full.values()
    assert calls == []


@pytest.mark.asyncio
async def test_full_init_is_unchanged_for_the_sidecar(spy_client) -> None:
    """The sidecar keeps the full init: every index it built before r5, and the migration."""
    _client, calls, _ctor, migration = spy_client
    await db.init_mongo()
    indexed = {c for c, m in calls if m == "create_index"}
    # The forty collections database.init_mongo indexed at be1bc1d6 (W3-K r4).
    before_r5 = {
        "requests", "learner_actions", "offline_heavy_actions", "threat_feed_ingestion",
        "admin_auth_log", "script_executions", "admin_audit", "admin_users", "user_preferences",
        "backups_meta", "acknowledged_logs", "siem_dead_letter", "dlp_events", "ai_event_chain",
        "ai_chain_checkpoints", "dlp_custom_rules", "dlp_cases", "investigation_cases", "ztna_apps",
        "directory_groups", "access_groups", "access_grants", "saas_posture_connectors",
        "saas_posture_inventory", "saas_posture_findings", "casb_rules", "policy_packs",
        "audit_bundles", "report_artifacts", "report_schedules", "dlp_exceptions",
        "dlp_fingerprints", "dlp_policies", "appeals", "rbi_sessions", "pilot_endpoints",
        "pilot_enrollment_codes", "directory_sync_policy", "directory_sync_snapshot",
        "browser_packages",
    }  # fmt: skip
    assert before_r5 <= indexed, sorted(before_r5 - indexed)
    migration.assert_awaited_once()
    assert migration.await_args.args[0] is db.rbi_sessions_collection


# --- each content worker's start path -----------------------------------------------------------


async def _run_lifespan(module_name: str, monkeypatch: pytest.MonkeyPatch) -> tuple[AsyncMock, AsyncMock]:
    from sidecar.app import config

    mod = importlib.import_module(module_name)
    full = AsyncMock(side_effect=AssertionError("a content worker must not run the full init_mongo"))
    worker = AsyncMock()
    monkeypatch.setattr(db, "init_mongo", full)
    monkeypatch.setattr(db, "init_mongo_worker", worker, raising=False)
    monkeypatch.setattr(db, "init_redis", AsyncMock())
    monkeypatch.setattr(db, "redis_client", None)
    monkeypatch.setattr(db, "mongo_client", None)
    # Idle start: no consumer loop is started by the worker (only its init path is under test).
    monkeypatch.setattr(config, "DLP_ENABLED", False, raising=False)
    monkeypatch.setattr(config, "FF_SAAS_POSTURE", False, raising=False)
    if module_name == "sidecar.app.dlp_engine_service":
        monkeypatch.setattr(mod, "validate_internal_token", lambda _t: None)
    if module_name == "sidecar.app.mail_engine.service":
        monkeypatch.setattr(mod.outbound, "ensure_indexes", AsyncMock())
        monkeypatch.setattr(mod.mail_settings, "_fernet", lambda: None)
        monkeypatch.setattr(mod.inbound, "start", lambda _create: [])
    async with mod.lifespan(mod.app):
        pass
    return full, worker


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "module_name",
    [
        "sidecar.app.dlp_engine_service",
        "sidecar.app.dlp_worker_service",
        "sidecar.app.saas_posture_worker_service",
        "sidecar.app.mail_engine.service",
    ],
)
async def test_each_content_worker_start_calls_the_worker_init(module_name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    full, worker = await _run_lifespan(module_name, monkeypatch)
    worker.assert_awaited_once_with()
    full.assert_not_awaited()


def test_the_sidecar_and_the_other_callers_keep_the_full_init() -> None:
    """Only the four content workers moved; every other start path still builds the indexes."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    full_callers = [
        "sidecar/app/main.py",
        "sidecar/app/selftest/probe.py",
        "scripts/ops/repair-audit-chain.py",
        "scripts/ops/migrate_mongo.py",
        "scripts/appliance/pr18_seed_links.py",
        "scripts/appliance/stack-prepare/sidecar-helper.py",
    ]
    for rel in full_callers:
        text = (root / rel).read_text(encoding="utf-8")
        assert "init_mongo()" in text and "init_mongo_worker" not in text, rel
    workers = [
        "sidecar/app/dlp_engine_service.py",
        "sidecar/app/dlp_worker_service.py",
        "sidecar/app/saas_posture_worker_service.py",
        "sidecar/app/mail_engine/service.py",
    ]
    for rel in workers:
        text = (root / rel).read_text(encoding="utf-8")
        assert "database.init_mongo_worker()" in text and "database.init_mongo()" not in text, rel
