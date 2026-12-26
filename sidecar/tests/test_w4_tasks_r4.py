"""W4-TASKS round 4: CA change always reaches a terminal state; host import skips symlinks."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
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


@pytest.fixture
def tasks_env(monkeypatch: pytest.MonkeyPatch, tmp_path):
    from sidecar.tests.fake_admin_users import FakeUsers, account

    _patch_lifespan_deps(monkeypatch)
    redis = _FakeRedis()
    install_tasks_mongo(monkeypatch, database_mod)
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
    return tmp_path, redis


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


def test_ca_start_without_identity_abort_status_fail_cancels(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Start with no staged identity, then abort while status read fails → cancelled."""
    from sidecar.app.tasks import store as task_store

    tmp_path, redis = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/start"):
            # Rotator omits fingerprint / staged_at.
            return 200, {"status": "staged"}
        if path.endswith("/ca/rotate/abort"):
            return 200, {"status": "idle", "aborted": True}
        return 500, {"error": "unexpected"}

    async def fake_get(path: str):
        raise RuntimeError("status read failed")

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
        abort = client.post(
            "/admin/certificates/ca/rotate/abort",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert abort.status_code == 200, abort.text

    rows = asyncio.run(store.list_all())
    ca_rows = [r for r in rows if r.get("kind") == "ca.change"]
    assert len(ca_rows) == 1, f"expected one ca.change row, got {ca_rows!r}"
    assert ca_rows[0]["state"] == "cancelled"
    assert str(ca_rows[0]["id"]).startswith("ca-rotate-")


def test_ca_start_with_identity_confirm_missing_fields_done(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Start with identity, confirm response missing fields → still done via recorded id."""
    from sidecar.app.tasks import store as task_store
    from sidecar.app.tasks.adapters import ca_task_id

    tmp_path, _redis = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    staged_at = "2026-12-15T01:00:00Z"
    fingerprint = "AA:BB:CC"
    # ca_task_id prefers fingerprint when both are present (same as start publish).
    expected_id = ca_task_id(fingerprint=fingerprint, staged_at=staged_at)

    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/start"):
            return 200, {
                "status": "staged",
                "fingerprint_sha256": fingerprint,
                "staged_at": staged_at,
            }
        if path.endswith("/ca/rotate/confirm"):
            # Confirm response omits staged identity fields.
            return 200, {"status": "active"}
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
        mid = asyncio.run(store.get(expected_id))
        assert mid is not None
        assert mid["state"] == "running"
        confirm = client.post(
            "/admin/certificates/ca/rotate/confirm",
            json={"confirm": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert confirm.status_code == 200, confirm.text

    final = asyncio.run(store.get(expected_id))
    assert final is not None
    assert final["state"] == "done"


def test_ca_two_leftover_nonterminal_fail_not_known(
    tasks_env, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Several leftover non-terminal ca.change rows → all failed not_known."""
    from sidecar.app.tasks import adapters, store as task_store

    tmp_path, _redis = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    tenant = "t-acme"
    for job_id in ("ca-rotate-left1", "ca-rotate-left2"):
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

    # No staged identity, no recorded current id → finish leftovers.
    async def fake_post(path: str, payload=None):
        if path.endswith("/ca/rotate/abort"):
            return 200, {"status": "idle", "aborted": True}
        return 500, {"error": "unexpected"}

    async def fake_get(path: str):
        return 200, {"status": "idle"}  # no fingerprint / staged_at

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)
    monkeypatch.setattr(certs_mod, "_rotator_get", fake_get)

    tok = _superadmin_token(monkeypatch, tmp_path)
    with caplog.at_level(logging.ERROR):
        with TestClient(app_main.app) as client:
            _assert_admin_refused(client, monkeypatch, tmp_path, "abort")
            abort = client.post(
                "/admin/certificates/ca/rotate/abort",
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert abort.status_code == 200, abort.text

    for job_id in ("ca-rotate-left1", "ca-rotate-left2"):
        row = asyncio.run(store.get(job_id))
        assert row is not None
        assert row["state"] == "failed"
        detail = (row.get("error") or {}).get("detail") or ""
        assert "not_known: CA change identity unreadable" in detail


def test_ca_happy_path_start_confirm_unchanged(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Happy path with staged identity on start and confirm still finishes done."""
    from sidecar.app.tasks import store as task_store
    from sidecar.app.tasks.adapters import ca_task_id

    tmp_path, _redis = tasks_env
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)

    staged_at = "2026-12-15T02:00:00Z"
    fingerprint = "11:22:33"
    expected_id = ca_task_id(fingerprint=fingerprint, staged_at=staged_at)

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
    with TestClient(app_main.app) as client:
        _assert_admin_refused(client, monkeypatch, tmp_path, "start", "confirm")
        start = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": "Lab CA"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert start.status_code == 200, start.text
        confirm = client.post(
            "/admin/certificates/ca/rotate/confirm",
            json={"confirm": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert confirm.status_code == 200, confirm.text

    final = asyncio.run(store.get(expected_id))
    assert final is not None
    assert final["state"] == "done"
    assert final["id"] == expected_id


def test_host_import_skips_symlink_task_file(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """A symlinked *.json under the host tasks dir must be skipped, never followed."""
    from sidecar.app.tasks import host_import

    tasks_dir = tmp_path / "tasks"
    tasks_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "secret.json"
    payload = {
        "id": "t-symlinked",
        "kind": "setup.apply",
        "title": {"key": "task.title.setupApply", "params": {}},
        "started_by": "appliance",
        "started_at": "2026-12-11T14:02:10Z",
        "updated_at": "2026-12-11T14:02:51Z",
        "ended_at": None,
        "state": "running",
        "waiting_on": None,
        "now": {"key": "task.now.encrypting", "params": {}},
        "steps": [],
        "measure": None,
        "leave": ["page_ok"],
        "cancellable": False,
        "result": None,
        "error": None,
        "scope": None,
        "visibility": ["admin", "superadmin", "auditor"],
        "source": "host",
    }
    target.write_text(json.dumps(payload), encoding="utf-8")
    link = tasks_dir / "t-symlinked.json"
    os.symlink(target, link)
    assert link.is_symlink()

    real = {
        **payload,
        "id": "t-real",
    }
    (tasks_dir / "t-real.json").write_text(json.dumps(real), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        result = host_import.import_host_tasks(tasks_dir)

    assert result.imported == 1
    assert any(t.get("id") == "t-real" for t in result.tasks)
    assert all(t.get("id") != "t-symlinked" for t in result.tasks)
    assert result.skipped >= 1
    assert any("symlink" in r.message.lower() for r in caplog.records)
