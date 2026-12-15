"""W4-TASKS round 2: adapters reach terminal state; free-text redaction leaves no planted secrets."""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_tasks_mongo import install_tasks_mongo
from sidecar.tests.test_logs_api import _FakeRedis, _mint_bearer, _patch_lifespan_deps

PLANTED_TOKEN = "sk-live-PLANTED_R2_TOKEN_aabb11"
PLANTED_PASSWORD = "password=SuperSecretR2Value99"
PLANTED_BEARER = "Bearer planted-r2-bearer-token-zz"
PLANTED_PEM = "-----BEGIN PRIVATE KEY-----\nPLANTED_R2_PRIVATE_KEY_MATERIAL\n-----END PRIVATE KEY-----"


@pytest.fixture
def tasks_env(monkeypatch: pytest.MonkeyPatch, tmp_path):
    from sidecar.tests.fake_admin_users import FakeUsers, account

    _patch_lifespan_deps(monkeypatch)
    install_tasks_mongo(monkeypatch, database_mod)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(config_mod, "SWG_SIDECAR_ROLE", "all")
    users = FakeUsers(
        [
            account("sara.l", ["admin"], auth_changed_at=0),
            account("nadia.r", ["auditor"], auth_changed_at=0),
        ]
    )
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    return tmp_path


def _assert_no_planted(blob: Any) -> None:
    text = str(blob)
    for secret in (PLANTED_TOKEN, "SuperSecretR2Value99", "planted-r2-bearer-token-zz", "PLANTED_R2_PRIVATE_KEY_MATERIAL"):
        assert secret not in text, f"planted secret leaked in {text!r}"


def test_adapter_job_done_moves_task_to_done(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.tasks import adapters, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    job_id = "job-feed-1"
    asyncio.run(
        adapters.publish_job_as_task(
            kind="intel.refresh",
            job_id=job_id,
            started_by="sara.l",
            status="queued",
            title_key="task.title.blocklistFeed",
        )
    )
    asyncio.run(
        adapters.publish_job_as_task(
            kind="intel.refresh",
            job_id=job_id,
            started_by="sara.l",
            status="running",
            message="ingesting",
        )
    )
    asyncio.run(
        adapters.publish_job_as_task(
            kind="intel.refresh",
            job_id=job_id,
            started_by="sara.l",
            status="done",
            message="ok",
        )
    )
    row = asyncio.run(store.get(job_id))
    assert row is not None
    assert row["state"] == "done"
    assert row.get("ended_at")


def test_adapter_unknown_terminal_outcome_fails_not_known(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.tasks import adapters, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    job_id = "job-unknown-1"
    asyncio.run(
        adapters.publish_job_as_task(
            kind="list.import",
            job_id=job_id,
            started_by="sara.l",
            status="running",
        )
    )
    asyncio.run(
        adapters.publish_job_as_task(
            kind="list.import",
            job_id=job_id,
            started_by="sara.l",
            status="vanished",
            message="redis key missing after worker exit",
            outcome_known=False,
        )
    )
    row = asyncio.run(store.get(job_id))
    assert row is not None
    assert row["state"] == "failed"
    detail = (row.get("error") or {}).get("detail") or ""
    assert "not_known" in detail.lower() or "not known" in detail.lower()


def test_blocklist_feed_runner_finishes_task(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    """End-to-end: the real feed job runner must leave the mirrored task terminal."""
    from sidecar.app import admin as admin_mod
    from sidecar.app.tasks import adapters, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    job_id = "feed-e2e-1"
    monkeypatch.setattr(
        admin_mod,
        "run_domain_blocklist_feed_once",
        AsyncMock(return_value=3),
    )
    asyncio.run(
        adapters.publish_job_as_task(
            kind="intel.refresh",
            job_id=job_id,
            started_by="sara.l",
            status="queued",
            title_key="task.title.blocklistFeed",
            tenant_id="global",
        )
    )
    asyncio.run(admin_mod._run_blocklist_feed_job(job_id, "global", "sara.l"))
    row = asyncio.run(store.get(job_id))
    assert row is not None, "task missing after feed job"
    assert row["state"] == "done", f"feed job left task in {row.get('state')!r}"


def test_whitelist_tranco_runner_finishes_task(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import admin_whitelist as wl_mod
    from sidecar.app.tasks import adapters, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    monkeypatch.setattr(config_mod, "WHITELIST_TRANCO_URL", "https://example.test/tranco.csv")
    job_id = "tranco-e2e-1"
    monkeypatch.setattr(
        wl_mod.whitelist_manager,
        "run_tranco_refresh_to_redis",
        AsyncMock(return_value=5),
    )
    monkeypatch.setattr(wl_mod.whitelist_local, "refresh_tenant_from_redis", AsyncMock())
    monkeypatch.setattr(wl_mod.whitelist_local, "publish_reload", AsyncMock())
    asyncio.run(
        adapters.publish_job_as_task(
            kind="list.import",
            job_id=job_id,
            started_by="sara.l",
            status="queued",
            title_key="task.title.trancoRefresh",
            tenant_id="global",
        )
    )
    asyncio.run(wl_mod._run_tranco_job(job_id, "global", "sara.l"))
    row = asyncio.run(store.get(job_id))
    assert row is not None
    assert row["state"] == "done", f"tranco job left task in {row.get('state')!r}"


def test_whitelist_upload_runner_finishes_task(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import admin_whitelist as wl_mod
    from sidecar.app.tasks import adapters, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    job_id = "upload-e2e-1"
    monkeypatch.setattr(
        wl_mod.whitelist_manager,
        "merge_domain_lines_into_redis",
        AsyncMock(return_value=2),
    )
    monkeypatch.setattr(wl_mod.whitelist_local, "refresh_tenant_from_redis", AsyncMock())
    monkeypatch.setattr(wl_mod.whitelist_local, "publish_reload", AsyncMock())
    asyncio.run(
        adapters.publish_job_as_task(
            kind="list.import",
            job_id=job_id,
            started_by="sara.l",
            status="queued",
            title_key="task.title.listImport",
            tenant_id="global",
        )
    )
    asyncio.run(wl_mod._run_upload_job(job_id, "global", "a.com\nb.com\n", False, "sara.l"))
    row = asyncio.run(store.get(job_id))
    assert row is not None
    assert row["state"] == "done", f"upload job left task in {row.get('state')!r}"


def test_blocklist_upload_runner_finishes_task(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import admin as admin_mod
    from sidecar.app.tasks import adapters, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", False)
    redis = database_mod.redis_client

    async def _sadd(key, *members):
        return len(members)

    async def _delete(key):
        return 1

    monkeypatch.setattr(redis, "sadd", _sadd, raising=False)
    monkeypatch.setattr(redis, "delete", _delete, raising=False)
    job_id = "bl-upload-e2e-1"
    asyncio.run(
        adapters.publish_job_as_task(
            kind="list.import",
            job_id=job_id,
            started_by="sara.l",
            status="queued",
            title_key="task.title.blocklistImport",
            tenant_id="global",
        )
    )
    asyncio.run(admin_mod._run_blocklist_upload_job(job_id, "global", "bad.example\n", False, "sara.l"))
    row = asyncio.run(store.get(job_id))
    assert row is not None
    assert row["state"] == "done", f"blocklist upload left task in {row.get('state')!r}"


def test_ca_rotate_helpers_and_certificate_routes_finish_task(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    """CA rotate must use a stable task id and finish on confirm/abort (not stay running)."""
    from pathlib import Path

    from sidecar.app.tasks import adapters, store as task_store
    from sidecar.app.tasks.adapters import ca_task_id

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    tid = ca_task_id(staged_at="2026-12-14T10:00:00Z")
    assert tid == ca_task_id(staged_at="2026-12-14T10:00:00Z")
    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=tid,
            started_by="sara.l",
            status="running",
            title_key="task.title.caChange",
        )
    )
    assert asyncio.run(store.get(tid))["state"] == "running"
    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=tid,
            started_by="sara.l",
            status="done",
            message="confirmed",
        )
    )
    assert asyncio.run(store.get(tid))["state"] == "done"

    src = Path(__file__).resolve().parents[1] / "app" / "certificates.py"
    text = src.read_text(encoding="utf-8")
    # confirm and abort must publish a terminal adapter update (not only start).
    confirm_idx = text.index("async def ca_rotate_confirm")
    abort_idx = text.index("async def ca_rotate_abort")
    next_after_abort = text.find("\nasync def ", abort_idx + 1)
    confirm = text[confirm_idx:abort_idx]
    abort = text[abort_idx:next_after_abort if next_after_abort > 0 else len(text)]
    assert "publish_job_as_task" in confirm or "complete_task" in confirm
    assert "publish_job_as_task" in abort or "fail_task" in abort or "cancel_task" in abort
    assert 'status="done"' in confirm or "status='done'" in confirm or "complete_task" in confirm
    assert (
        'status="cancelled"' in abort
        or 'status="failed"' in abort
        or "fail_task" in abort
        or "cancel_task" in abort
    )


def test_now_message_and_step_text_redacted(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.tasks import adapters, publish, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    row = asyncio.run(
        adapters.publish_job_as_task(
            kind="list.import",
            job_id="redact-now-1",
            started_by="sara.l",
            status="running",
            message=f"upstream said token={PLANTED_TOKEN} {PLANTED_PASSWORD} {PLANTED_BEARER}",
        )
    )
    msg = ((row.get("now") or {}).get("params") or {}).get("message") or ""
    _assert_no_planted(msg)

    updated = asyncio.run(
        publish.update_task(
            "redact-now-1",
            steps=[
                {
                    "name": {"key": "task.step.custom", "params": {"note": PLANTED_PEM}},
                    "state": "current",
                }
            ],
        )
    )
    _assert_no_planted(updated.get("steps"))

    tok = _mint_bearer(monkeypatch, tasks_env, roles=["admin"], sub="sara.l")
    with TestClient(app_main.app) as client:
        r = client.get("/api/v1/tasks/redact-now-1", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    _assert_no_planted(r.json())


def test_host_import_redacts_error_and_now(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    from pathlib import Path

    from sidecar.app.tasks import host_import

    tasks_dir = tmp_path / "tasks"
    tasks_dir.mkdir()
    payload = {
        "id": "t-host-secret",
        "kind": "disk.encrypt",
        "title": {"key": "task.title.diskEncrypt", "params": {}},
        "started_by": "appliance",
        "started_at": "2026-12-11T14:02:10Z",
        "updated_at": "2026-12-11T14:02:51Z",
        "ended_at": "2026-12-11T14:03:00Z",
        "state": "failed",
        "waiting_on": None,
        "now": {"key": "task.now.jobMessage", "params": {"message": f"clevis failed {PLANTED_BEARER}"}},
        "steps": [{"name": {"key": "task.step.x", "params": {"detail": PLANTED_PASSWORD}}, "state": "failed"}],
        "measure": None,
        "leave": ["no_power_off"],
        "cancellable": False,
        "result": None,
        "error": {"detail": f"token={PLANTED_TOKEN} {PLANTED_PEM}", "next": {"key": "task.next.tryAgain", "params": {}}},
        "scope": None,
        "visibility": ["admin", "superadmin", "auditor"],
        "source": "host",
    }
    (tasks_dir / "t-host-secret.json").write_text(json.dumps(payload), encoding="utf-8")
    result = host_import.import_host_tasks(tasks_dir)
    assert result.imported == 1
    _assert_no_planted(result.tasks[0])
    # File on disk may still hold secrets (host writer owns redaction before write); imported view must not.
    _ = Path
