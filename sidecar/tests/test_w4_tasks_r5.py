"""W4-TASKS round 5: CA confirm/abort dual-id, supersede on start, Redis+Mongo current id."""

from __future__ import annotations

import asyncio
import logging
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import certificates as certs_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_tasks_mongo import install_tasks_mongo
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl
from sidecar.tests.test_logs_api import _FakeRedis, _mint_bearer, _patch_lifespan_deps


class _FakeCurrentCaColl:
    """Minimal Mongo stand-in for tasks_ca_change_current."""

    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}

    async def update_one(self, query: dict, update: dict, upsert: bool = False):
        _id = query.get("_id")
        if _id is None:
            return
        doc = self.docs.get(_id, {"_id": _id})
        doc.update(update.get("$set") or {})
        self.docs[_id] = doc

    async def find_one(self, query: dict):
        _id = query.get("_id")
        doc = self.docs.get(_id)
        return dict(doc) if doc else None

    async def delete_one(self, query: dict):
        self.docs.pop(query.get("_id"), None)


@pytest.fixture
def tasks_env(monkeypatch: pytest.MonkeyPatch, tmp_path):
    from sidecar.tests.fake_admin_users import FakeUsers, account

    _patch_lifespan_deps(monkeypatch)
    redis = _FakeRedis()
    mongo = _FakeCurrentCaColl()
    install_tasks_mongo(
        monkeypatch,
        database_mod,
        also={"tasks_ca_change_current": mongo},
    )
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    monkeypatch.setattr(config_mod, "SWG_SIDECAR_ROLE", "all")
    users = FakeUsers(
        [
            account("sara.l", ["admin"], auth_changed_at=0),
            account("karim", ["superadmin"], auth_changed_at=0),
        ]
    )
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    return tmp_path, redis, mongo


def _admin_token(monkeypatch, tmp_path):
    return _mint_bearer(
        monkeypatch,
        tmp_path,
        roles=["admin"],
        sub="sara.l",
        tenant_id="t-acme",
    )


def _superadmin_token(monkeypatch, tmp_path):
    """W10 A9 (B-124, decision 8): CA rotation start/confirm/abort are superadmin only."""
    return _mint_bearer(
        monkeypatch,
        tmp_path,
        roles=["superadmin"],
        sub="karim",
        tenant_id="t-acme",
    )


_CA_ROUTE = {
    "start": ("/admin/certificates/ca/rotate/start", {"common_name": "Lab CA"}),
    "confirm": ("/admin/certificates/ca/rotate/confirm", {"confirm": True}),
    "abort": ("/admin/certificates/ca/rotate/abort", None),
}


def _assert_admin_refused(client, monkeypatch, tmp_path, *routes):
    """W10 A9: an admin gets 403 on each CA route, before any rotator call or task row."""
    admin = _admin_token(monkeypatch, tmp_path)
    for route in routes:
        path, body = _CA_ROUTE[route]
        r = client.post(path, json=body, headers={"Authorization": f"Bearer {admin}"})
        assert r.status_code == 403, r.text


def test_ca_start_minted_confirm_with_identity_both_done(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Start without identity (minted) → confirm with identity → both rows done."""
    from sidecar.app.tasks import store as task_store
    from sidecar.app.tasks.adapters import ca_task_id

    tmp_path, _redis, _mongo = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    fingerprint = "FF:EE:DD"
    staged_at = "2026-12-15T10:00:00Z"
    identity_id = ca_task_id(fingerprint=fingerprint, staged_at=staged_at)
    minted_ids: list[str] = []

    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/start"):
            return 200, {"status": "staged"}  # no fingerprint / staged_at
        if path.endswith("/ca/rotate/confirm"):
            return 200, {
                "status": "active",
                "fingerprint_sha256": fingerprint,
                "staged_at": staged_at,
            }
        return 500, {"error": "unexpected"}

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)

    tok = _superadmin_token(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        _assert_admin_refused(client, monkeypatch, tmp_path, "start", "confirm")
        start = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": "Lab CA"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert start.status_code == 200, start.text
        rows = asyncio.run(store.list_all())
        ca_rows = [r for r in rows if r.get("kind") == "ca.change"]
        assert len(ca_rows) == 1
        minted_id = ca_rows[0]["id"]
        minted_ids.append(minted_id)
        assert minted_id != identity_id
        assert ca_rows[0]["state"] == "running"

        confirm = client.post(
            "/admin/certificates/ca/rotate/confirm",
            json={"confirm": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert confirm.status_code == 200, confirm.text

    minted = asyncio.run(store.get(minted_id))
    identity = asyncio.run(store.get(identity_id))
    assert minted is not None and minted["state"] == "done"
    assert identity is not None and identity["state"] == "done"


def test_ca_start_minted_abort_with_identity_both_cancelled(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Start without identity (minted) → abort with identity → both rows cancelled."""
    from sidecar.app.tasks import store as task_store
    from sidecar.app.tasks.adapters import ca_task_id

    tmp_path, _redis, _mongo = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    fingerprint = "AA:11:22"
    staged_at = "2026-12-15T11:00:00Z"
    identity_id = ca_task_id(fingerprint=fingerprint, staged_at=staged_at)

    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/start"):
            return 200, {"status": "staged"}
        if path.endswith("/ca/rotate/abort"):
            return 200, {"status": "idle", "aborted": True}
        return 500, {"error": "unexpected"}

    async def fake_get(path: str):
        return 200, {
            "status": "staged",
            "fingerprint_sha256": fingerprint,
            "staged_at": staged_at,
        }

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)
    monkeypatch.setattr(certs_mod, "_rotator_get", fake_get)

    tok = _superadmin_token(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        _assert_admin_refused(client, monkeypatch, tmp_path, "start", "abort")
        start = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": "Lab CA"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert start.status_code == 200, start.text
        rows = asyncio.run(store.list_all())
        ca_rows = [r for r in rows if r.get("kind") == "ca.change"]
        assert len(ca_rows) == 1
        minted_id = ca_rows[0]["id"]
        assert minted_id != identity_id

        abort = client.post(
            "/admin/certificates/ca/rotate/abort",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert abort.status_code == 200, abort.text

    minted = asyncio.run(store.get(minted_id))
    identity = asyncio.run(store.get(identity_id))
    assert minted is not None and minted["state"] == "cancelled"
    assert identity is not None and identity["state"] == "cancelled"


def test_ca_second_start_supersedes_first_nonterminal(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two starts (with then without identity) → first cancelled/superseded, second running."""
    from sidecar.app.tasks import store as task_store
    from sidecar.app.tasks.adapters import ca_task_id

    tmp_path, _redis, _mongo = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    fingerprint = "BB:CC:DD"
    staged_at = "2026-12-15T12:00:00Z"
    first_id = ca_task_id(fingerprint=fingerprint, staged_at=staged_at)
    starts = {"n": 0}

    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/start"):
            starts["n"] += 1
            if starts["n"] == 1:
                return 200, {
                    "status": "staged",
                    "fingerprint_sha256": fingerprint,
                    "staged_at": staged_at,
                }
            return 200, {"status": "staged"}  # second: no identity
        return 500, {"error": "unexpected"}

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)

    tok = _superadmin_token(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        _assert_admin_refused(client, monkeypatch, tmp_path, "start")
        first = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": "Lab CA"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert first.status_code == 200, first.text
        mid = asyncio.run(store.get(first_id))
        assert mid is not None and mid["state"] == "running"

        second = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": "Lab CA 2"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert second.status_code == 200, second.text

    first_row = asyncio.run(store.get(first_id))
    assert first_row is not None
    assert first_row["state"] == "cancelled"
    now = first_row.get("now") or {}
    params = now.get("params") or {}
    blob = f"{now!r} {params!r} {(first_row.get('error') or {})!r}"
    assert "superseded by a new CA change" in blob

    rows = asyncio.run(store.list_all())
    ca_rows = [r for r in rows if r.get("kind") == "ca.change"]
    running = [r for r in ca_rows if r.get("state") == "running"]
    assert len(running) == 1
    assert running[0]["id"] != first_id
    assert str(running[0]["id"]).startswith("ca-rotate-")


def test_ca_confirm_fails_other_stale_nonterminal(
    tasks_env, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """After confirm, a stale non-terminal ca.change (not identity/recorded) is failed."""
    from sidecar.app.tasks import adapters, store as task_store
    from sidecar.app.tasks.adapters import ca_task_id

    tmp_path, _redis, _mongo = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    fingerprint = "11:22:33"
    staged_at = "2026-12-15T13:00:00Z"
    identity_id = ca_task_id(fingerprint=fingerprint, staged_at=staged_at)
    # Planted after start so supersede does not cancel it; confirm must fail it.
    stale_id = "ca-rotate-stale-other"

    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/start"):
            return 200, {
                "status": "staged",
                "fingerprint_sha256": fingerprint,
                "staged_at": staged_at,
            }
        if path.endswith("/ca/rotate/confirm"):
            return 200, {
                "status": "active",
                "fingerprint_sha256": fingerprint,
                "staged_at": staged_at,
            }
        return 500, {"error": "unexpected"}

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)

    tok = _superadmin_token(monkeypatch, tmp_path)
    with caplog.at_level(logging.ERROR):
        with TestClient(app_main.app) as client:
            _assert_admin_refused(client, monkeypatch, tmp_path, "start", "confirm")
            start = client.post(
                "/admin/certificates/ca/rotate/start",
                json={"common_name": "Lab CA"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert start.status_code == 200, start.text
            asyncio.run(
                adapters.publish_job_as_task(
                    kind="ca.change",
                    job_id=stale_id,
                    started_by="sara.l",
                    status="running",
                    title_key="task.title.caChange",
                    tenant_id="t-acme",
                )
            )
            planted = asyncio.run(store.get(stale_id))
            assert planted is not None and planted["state"] == "running"
            confirm = client.post(
                "/admin/certificates/ca/rotate/confirm",
                json={"confirm": True},
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert confirm.status_code == 200, confirm.text

    primary = asyncio.run(store.get(identity_id))
    assert primary is not None and primary["state"] == "done"
    stale = asyncio.run(store.get(stale_id))
    assert stale is not None
    assert stale["state"] == "failed"
    detail = (stale.get("error") or {}).get("detail") or ""
    assert "not_known: superseded or identity unreadable" in detail
    assert any(
        "superseded or identity unreadable" in r.message
        or "other non-terminal ca.change" in r.message
        for r in caplog.records
    )


def test_ca_current_id_mongo_survives_empty_redis(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Redis set ok but Redis later empty → Mongo read finds the id."""
    from sidecar.app.tasks import adapters, store as task_store
    from sidecar.app.tasks.adapters import _ca_current_redis_key

    _tmp_path, redis, mongo = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)
    tenant = "t-acme"
    job_id = "ca-rotate-dual-store"
    # get_current ignores missing/terminal rows; plant a usable non-terminal row.
    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=job_id,
            started_by="sara.l",
            status="running",
            title_key="task.title.caChange",
            tenant_id=tenant,
        )
    )

    asyncio.run(adapters.set_current_ca_change_task_id(tenant, job_id))
    # Redis wrote successfully…
    key = _ca_current_redis_key(tenant)
    assert redis.kv.get(key) == job_id
    # …and Mongo must also hold it (both, best-effort each).
    assert mongo.docs.get(tenant, {}).get("task_id") == job_id

    # Redis later empty (eviction / flush).
    redis.kv.pop(key, None)
    assert redis.kv.get(key) is None

    found = asyncio.run(adapters.get_current_ca_change_task_id(tenant))
    assert found == job_id
