"""W4-TASKS round 6: terminal never reopens; identity vs recorded finish; stale current id."""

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
        self.delete_fail = False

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
        if self.delete_fail:
            raise RuntimeError("mongo delete failed")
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


def test_cancelled_row_done_publish_stays_cancelled(
    tasks_env, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """P1: cancelled → done refused in the store write path; row stays cancelled."""
    from sidecar.app.tasks import adapters, store as task_store

    _tmp_path, _redis, _mongo = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    job_id = "ca-rotate-terminal-guard"
    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=job_id,
            started_by="sara.l",
            status="running",
            title_key="task.title.caChange",
            tenant_id="t-acme",
        )
    )
    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=job_id,
            started_by="sara.l",
            status="cancelled",
            message="aborted",
            title_key="task.title.caChange",
            tenant_id="t-acme",
        )
    )
    cancelled = asyncio.run(store.get(job_id))
    assert cancelled is not None and cancelled["state"] == "cancelled"
    ended = cancelled.get("ended_at")

    with caplog.at_level(logging.WARNING):
        asyncio.run(
            adapters.publish_job_as_task(
                kind="ca.change",
                job_id=job_id,
                started_by="sara.l",
                status="done",
                message="confirmed",
                title_key="task.title.caChange",
                tenant_id="t-acme",
            )
        )

    again = asyncio.run(store.get(job_id))
    assert again is not None
    assert again["state"] == "cancelled"
    assert again.get("ended_at") == ended
    assert any(
        "refusing" in r.message.lower() and job_id in r.message
        for r in caplog.records
    )


def test_stale_confirm_of_superseded_identity_leaves_new_running(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1: old superseded + new running → stale confirm of old identity → old cancelled, new running."""
    from sidecar.app.tasks import store as task_store
    from sidecar.app.tasks.adapters import ca_task_id

    tmp_path, _redis, _mongo = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    old_fp = "OLD:FP:01"
    old_staged = "2026-12-15T14:00:00Z"
    old_id = ca_task_id(fingerprint=old_fp, staged_at=old_staged)
    starts = {"n": 0}
    new_minted: list[str] = []

    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/start"):
            starts["n"] += 1
            if starts["n"] == 1:
                return 200, {
                    "status": "staged",
                    "fingerprint_sha256": old_fp,
                    "staged_at": old_staged,
                }
            return 200, {"status": "staged"}  # second: mint
        if path.endswith("/ca/rotate/confirm"):
            # Stale confirm still returns the *old* staged identity.
            return 200, {
                "status": "active",
                "fingerprint_sha256": old_fp,
                "staged_at": old_staged,
            }
        return 500, {"error": "unexpected"}

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)

    tok = _superadmin_token(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        _assert_admin_refused(client, monkeypatch, tmp_path, "start", "confirm")
        first = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": "Lab CA"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert first.status_code == 200, first.text
        mid = asyncio.run(store.get(old_id))
        assert mid is not None and mid["state"] == "running"

        second = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": "Lab CA 2"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert second.status_code == 200, second.text
        rows = asyncio.run(store.list_all())
        ca_rows = [r for r in rows if r.get("kind") == "ca.change"]
        running = [r for r in ca_rows if r.get("state") == "running"]
        assert len(running) == 1
        new_id = running[0]["id"]
        new_minted.append(new_id)
        assert new_id != old_id
        old_after = asyncio.run(store.get(old_id))
        assert old_after is not None and old_after["state"] == "cancelled"

        confirm = client.post(
            "/admin/certificates/ca/rotate/confirm",
            json={"confirm": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert confirm.status_code == 200, confirm.text

    old_final = asyncio.run(store.get(old_id))
    new_final = asyncio.run(store.get(new_id))
    assert old_final is not None and old_final["state"] == "cancelled"
    assert new_final is not None and new_final["state"] == "running"


def test_partial_clear_stale_terminal_id_ignored(
    tasks_env, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """P2: Redis cleared, Mongo delete failed → get ignores stale id whose row is terminal."""
    from sidecar.app.tasks import adapters, store as task_store
    from sidecar.app.tasks.adapters import _ca_current_redis_key

    _tmp_path, redis, mongo = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    tenant = "t-acme"
    job_id = "ca-rotate-stale-current"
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
    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=job_id,
            started_by="sara.l",
            status="done",
            message="confirmed",
            title_key="task.title.caChange",
            tenant_id=tenant,
        )
    )
    asyncio.run(adapters.set_current_ca_change_task_id(tenant, job_id))
    key = _ca_current_redis_key(tenant)
    assert redis.kv.get(key) == job_id
    assert mongo.docs.get(tenant, {}).get("task_id") == job_id

    mongo.delete_fail = True
    with caplog.at_level(logging.WARNING):
        asyncio.run(adapters.clear_current_ca_change_task_id(tenant))
    assert redis.kv.get(key) is None
    assert mongo.docs.get(tenant, {}).get("task_id") == job_id
    assert any(
        "mongo" in r.message.lower() and "clear" in r.message.lower()
        for r in caplog.records
    )

    found = asyncio.run(adapters.get_current_ca_change_task_id(tenant))
    assert found is None


def test_identity_missing_one_nonterminal_gets_outcome(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2: identity row missing + no usable record + exactly one non-terminal → same outcome."""
    from sidecar.app.tasks import adapters, store as task_store
    from sidecar.app.tasks.adapters import ca_task_id

    tmp_path, _redis, _mongo = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    tenant = "t-acme"
    leftover_id = "ca-rotate-only-left"
    # Confirm will claim an identity that was never started (row missing).
    ghost_id = ca_task_id(fingerprint="GG:HH:II", staged_at="2026-12-15T15:00:00Z")
    assert ghost_id != leftover_id

    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=leftover_id,
            started_by="sara.l",
            status="running",
            title_key="task.title.caChange",
            tenant_id=tenant,
        )
    )
    # No recorded current id (and none usable).

    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/confirm"):
            return 200, {
                "status": "active",
                "fingerprint_sha256": "GG:HH:II",
                "staged_at": "2026-12-15T15:00:00Z",
            }
        return 500, {"error": "unexpected"}

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)

    tok = _superadmin_token(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        _assert_admin_refused(client, monkeypatch, tmp_path, "confirm")
        confirm = client.post(
            "/admin/certificates/ca/rotate/confirm",
            json={"confirm": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert confirm.status_code == 200, confirm.text

    leftover = asyncio.run(store.get(leftover_id))
    assert leftover is not None
    assert leftover["state"] == "done"
    ghost = asyncio.run(store.get(ghost_id))
    # Ghost identity must not be minted as a second terminal row when resolving via leftover.
    assert ghost is None or ghost.get("state") != "done" or leftover["state"] == "done"
    # Preferred: no ghost row created when finishing the single leftover.
    assert ghost is None


def test_identity_missing_several_nonterminal_fail_not_known(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2: identity row missing + no usable record + several non-terminals → failed not_known."""
    from sidecar.app.tasks import adapters, store as task_store

    tmp_path, _redis, _mongo = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    tenant = "t-acme"
    for job_id in ("ca-rotate-a", "ca-rotate-b"):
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

    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/confirm"):
            return 200, {
                "status": "active",
                "fingerprint_sha256": "ZZ:YY:XX",
                "staged_at": "2026-12-15T16:00:00Z",
            }
        return 500, {"error": "unexpected"}

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)

    tok = _superadmin_token(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        _assert_admin_refused(client, monkeypatch, tmp_path, "confirm")
        confirm = client.post(
            "/admin/certificates/ca/rotate/confirm",
            json={"confirm": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert confirm.status_code == 200, confirm.text

    for job_id in ("ca-rotate-a", "ca-rotate-b"):
        row = asyncio.run(store.get(job_id))
        assert row is not None
        assert row["state"] == "failed"
        detail = (row.get("error") or {}).get("detail") or ""
        assert "not_known: CA change identity unreadable" in detail
