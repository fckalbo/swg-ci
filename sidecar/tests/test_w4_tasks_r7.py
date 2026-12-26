"""W4-TASKS round 7: shared Mongo store, atomic terminal guard, identity no-op info."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import certificates as certs_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_tasks_mongo import FakeTasksColl, install_tasks_mongo
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl
from sidecar.tests.test_logs_api import _FakeRedis, _mint_bearer, _patch_lifespan_deps
from sidecar.tests.test_w4_tasks_r6 import _FakeCurrentCaColl, _assert_admin_refused, _superadmin_token


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _base_row(**overrides: Any) -> dict[str, Any]:
    row = {
        "id": "t-shared-1",
        "kind": "backup.create",
        "title": {"key": "task.title.backupCreate", "params": {}},
        "started_by": "sara.l",
        "started_at": _iso_now(),
        "updated_at": _iso_now(),
        "ended_at": None,
        "state": "running",
        "waiting_on": None,
        "now": {"key": "task.now.writingBackup", "params": {}},
        "steps": [],
        "measure": None,
        "leave": ["page_ok"],
        "cancellable": False,
        "result": None,
        "error": None,
        "scope": None,
        "visibility": ["admin", "superadmin", "auditor"],
        "source": "sidecar",
        "tenant_id": "t-acme",
    }
    row.update(overrides)
    return row


@pytest.fixture
def tasks_env(monkeypatch: pytest.MonkeyPatch, tmp_path):
    from sidecar.tests.fake_admin_users import FakeUsers, account

    _patch_lifespan_deps(monkeypatch)
    redis = _FakeRedis()
    mongo_ca = _FakeCurrentCaColl()
    tasks_coll = install_tasks_mongo(
        monkeypatch,
        database_mod,
        also={"tasks_ca_change_current": mongo_ca},
    )
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    monkeypatch.setattr(config_mod, "SWG_SIDECAR_ROLE", "all")
    users = FakeUsers(
        [account("sara.l", ["admin"], auth_changed_at=0), account("karim", ["superadmin"], auth_changed_at=0)]
    )
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    return tmp_path, redis, mongo_ca, tasks_coll


def test_two_store_instances_share_mongo_rows(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ruling 1: every worker/restart sees the same rows via Mongo ``tasks``."""
    from sidecar.app.tasks import store as task_store

    _tmp, _redis, _ca, coll = tasks_env
    worker_a = task_store.TaskStore(host_dir=None)
    worker_b = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: worker_a)
    task_store.reset_store_for_tests(worker_a)

    asyncio.run(worker_a.upsert(_base_row(id="t-across-workers")))
    assert "t-across-workers" in coll.docs

    found = asyncio.run(worker_b.get("t-across-workers"))
    assert found is not None
    assert found["id"] == "t-across-workers"
    assert found["state"] == "running"


def test_list_tasks_503_when_mongo_unavailable(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ruling 1: Mongo down → 503 plain message, never a per-worker partial list."""
    from sidecar.app.tasks import store as task_store

    tmp_path, _redis, _ca, _coll = tasks_env
    monkeypatch.setattr(
        database_mod,
        "authenticated_collection",
        lambda _name: None,
    )
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)
    # Poison a local cache so a partial list would be tempting.
    store._by_id["t-stale-cache"] = _base_row(id="t-stale-cache")

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="sara.l", tenant_id="t-acme")
    with TestClient(app_main.app) as client:
        r = client.get("/api/v1/tasks", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 503, r.text
    detail = r.json().get("detail") if r.headers.get("content-type", "").startswith("application/json") else r.text
    text = detail if isinstance(detail, str) else str(detail)
    assert "unavailable" in text.lower()
    assert "t-stale-cache" not in r.text


def test_host_refresh_cannot_reopen_cancelled_row(
    tasks_env, monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """Ruling 2: host file reopen of a cancelled row stays cancelled (atomic write path)."""
    from sidecar.app.tasks import store as task_store

    _tmp, _redis, _ca, coll = tasks_env
    host_dir = tmp_path / "host-tasks"
    host_dir.mkdir()
    store = task_store.TaskStore(host_dir=host_dir)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    cancelled = _base_row(
        id="t-host-reopen",
        kind="setup.apply",
        state="cancelled",
        source="host",
        ended_at=_iso_now(),
        cancellable=False,
    )
    asyncio.run(store.upsert(cancelled))
    assert asyncio.run(store.get("t-host-reopen"))["state"] == "cancelled"

    reopen = dict(cancelled)
    reopen["state"] = "running"
    reopen["ended_at"] = None
    reopen["updated_at"] = _iso_now()
    (host_dir / "t-host-reopen.json").write_text(json.dumps(reopen), encoding="utf-8")

    asyncio.run(store.refresh_host_tasks(force=True))
    again = asyncio.run(store.get("t-host-reopen"))
    assert again is not None
    assert again["state"] == "cancelled"
    assert coll.docs["t-host-reopen"]["state"] == "cancelled"


def test_concurrent_terminal_writers_one_outcome(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ruling 2: two concurrent writers → one terminal outcome (no cancelled↔done flip)."""
    from sidecar.app.tasks import store as task_store

    _tmp, _redis, _ca, coll = tasks_env
    store_a = task_store.TaskStore(host_dir=None)
    store_b = task_store.TaskStore(host_dir=None)
    task_store.reset_store_for_tests(store_a)

    asyncio.run(store_a.upsert(_base_row(id="t-race", state="running")))

    async def to_cancelled() -> dict[str, Any]:
        row = _base_row(id="t-race", state="cancelled", ended_at=_iso_now())
        return await store_a.upsert(row)

    async def to_done() -> dict[str, Any]:
        row = _base_row(id="t-race", state="done", ended_at=_iso_now())
        return await store_b.upsert(row)

    async def race() -> tuple[dict[str, Any], dict[str, Any]]:
        return await asyncio.gather(to_cancelled(), to_done())

    left, right = asyncio.run(race())
    final_states = {left["state"], right["state"]}
    # One writer applied its terminal state; the other saw that terminal and kept it.
    assert final_states <= {"cancelled", "done"}
    assert len(final_states) == 1
    assert coll.docs["t-race"]["state"] in ("cancelled", "done")
    assert coll.docs["t-race"]["state"] == left["state"] == right["state"]


def test_identity_missing_zero_leftovers_noop_info(
    tasks_env, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Ruling 3: identity missing + no usable record + zero leftovers → no-op, info log."""
    from sidecar.app.tasks import adapters, store as task_store
    from sidecar.app.tasks.adapters import ca_task_id

    tmp_path, _redis, _ca, _coll = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    ghost_id = ca_task_id(fingerprint="NO:ROW:00", staged_at="2026-12-15T18:00:00Z")

    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/confirm"):
            return 200, {
                "status": "active",
                "fingerprint_sha256": "NO:ROW:00",
                "staged_at": "2026-12-15T18:00:00Z",
            }
        return 500, {"error": "unexpected"}

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)

    tok = _superadmin_token(monkeypatch, tmp_path)
    with caplog.at_level(logging.INFO):
        with TestClient(app_main.app) as client:
            _assert_admin_refused(client, monkeypatch, tmp_path, "confirm")
            confirm = client.post(
                "/admin/certificates/ca/rotate/confirm",
                json={"confirm": True},
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert confirm.status_code == 200, confirm.text

    assert asyncio.run(store.get(ghost_id)) is None
    assert asyncio.run(store.list_all()) == []
    assert any(
        "no-op" in r.message.lower() or "nothing to finish" in r.message.lower() or "zero leftover" in r.message.lower()
        for r in caplog.records
        if r.levelno == logging.INFO
    ), [r.message for r in caplog.records if r.name.startswith("sidecar")]
