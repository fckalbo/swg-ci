"""W4-TASKS: Tasks API contract, role visibility, cancel, measure honesty, secret redaction.

Failing first: /api/v1/tasks list/get/cancel, visibility filter per role (negative),
error.detail never stores a planted secret, no % without measure.total.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_tasks_mongo import install_tasks_mongo
from sidecar.tests.test_logs_api import _FakeRedis, _mint_bearer, _patch_lifespan_deps


PLANTED_SECRET = "sk-live-PLANTED_TASK_SECRET_9f3a2b"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _base_task(**overrides: Any) -> dict[str, Any]:
    now = _utcnow()
    task = {
        "id": "t-admin1",
        "kind": "backup.create",
        "title": {"key": "task.title.backupCreate", "params": {}},
        "started_by": "sara.l",
        "started_at": _iso(now - timedelta(minutes=5)),
        "updated_at": _iso(now - timedelta(seconds=10)),
        "ended_at": None,
        "state": "running",
        "waiting_on": None,
        "now": {"key": "task.now.writingBackup", "params": {}},
        "steps": [
            {"name": {"key": "task.step.collect"}, "state": "done", "took_s": 3},
            {"name": {"key": "task.step.writeFile"}, "state": "current"},
        ],
        "measure": None,
        "leave": ["page_ok"],
        "cancellable": False,
        "result": None,
        "error": None,
        "scope": None,
        "visibility": ["admin", "superadmin", "auditor"],
        "source": "sidecar",
    }
    task.update(overrides)
    return task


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
            account("editor.me", ["policy_editor"], auth_changed_at=0),
            account("ops", ["superadmin"], auth_changed_at=0),
        ]
    )
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    return tmp_path


def test_tasks_module_exports_store_and_routes() -> None:
    from sidecar.app.tasks import publish, routes, store, visibility

    assert hasattr(store, "TaskStore")
    assert hasattr(publish, "publish_task")
    assert hasattr(visibility, "caller_may_see")
    assert routes.router is not None


def test_list_tasks_endpoint_exists(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.tasks import store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    asyncio.run(store.upsert(_base_task()))

    tok = _mint_bearer(monkeypatch, tasks_env, roles=["admin"], sub="sara.l")
    with TestClient(app_main.app) as client:
        r = client.get("/api/v1/tasks", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert "items" in body
    assert any(t.get("id") == "t-admin1" for t in body["items"])


def test_get_task_by_id(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.tasks import store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    asyncio.run(store.upsert(_base_task(id="t-show1")))

    tok = _mint_bearer(monkeypatch, tasks_env, roles=["auditor"], sub="nadia.r")
    with TestClient(app_main.app) as client:
        r = client.get("/api/v1/tasks/t-show1", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    assert r.json()["id"] == "t-show1"


def test_cancel_only_when_cancellable(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.tasks import store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    asyncio.run(store.upsert(_base_task(id="t-nocancel", cancellable=False)))
    asyncio.run(
        store.upsert(
            _base_task(
                id="t-cancel",
                cancellable=True,
                kind="report.export",
                visibility=["admin", "superadmin", "auditor"],
            )
        )
    )

    tok = _mint_bearer(monkeypatch, tasks_env, roles=["admin"], sub="sara.l")
    with TestClient(app_main.app) as client:
        denied = client.post(
            "/api/v1/tasks/t-nocancel/cancel",
            headers={"Authorization": f"Bearer {tok}"},
        )
        ok = client.post(
            "/api/v1/tasks/t-cancel/cancel",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert denied.status_code in (400, 409), denied.text
    assert ok.status_code == 200, ok.text
    assert ok.json()["state"] == "cancelled"


@pytest.mark.parametrize(
    "role,sub,seed,must_see,must_not_see",
    [
        (
            "admin",
            "sara.l",
            [
                _base_task(id="t-a1", visibility=["admin", "superadmin", "auditor"]),
                _base_task(
                    id="t-pe1",
                    kind="list.import",
                    started_by="editor.x",
                    visibility=["admin", "superadmin", "auditor", "policy_editor"],
                ),
            ],
            ["t-a1", "t-pe1"],
            [],
        ),
        (
            "auditor",
            "nadia.r",
            [
                _base_task(id="t-a2", visibility=["admin", "superadmin", "auditor"]),
                _base_task(
                    id="t-pe2",
                    kind="list.import",
                    started_by="editor.x",
                    visibility=["admin", "superadmin", "auditor", "policy_editor"],
                ),
            ],
            ["t-a2", "t-pe2"],
            [],
        ),
        (
            "policy_editor",
            "editor.me",
            [
                _base_task(
                    id="t-mine",
                    kind="list.import",
                    started_by="editor.me",
                    visibility=["admin", "superadmin", "auditor", "policy_editor"],
                ),
                _base_task(
                    id="t-other",
                    kind="list.import",
                    started_by="editor.other",
                    visibility=["admin", "superadmin", "auditor", "policy_editor"],
                ),
                _base_task(
                    id="t-sys",
                    kind="stack.start",
                    started_by="appliance",
                    visibility=["admin", "superadmin", "auditor"],
                ),
            ],
            ["t-mine"],
            ["t-other", "t-sys"],
        ),
        (
            "superadmin",
            "ops",
            [
                _base_task(id="t-s1", visibility=["admin", "superadmin", "auditor"]),
            ],
            ["t-s1"],
            [],
        ),
    ],
)
def test_list_tasks_role_visibility_negative(
    tasks_env,
    monkeypatch: pytest.MonkeyPatch,
    role: str,
    sub: str,
    seed: list[dict],
    must_see: list[str],
    must_not_see: list[str],
) -> None:
    """Every row the API returns must be one the caller's role may see."""
    from sidecar.app.tasks import store as task_store
    from sidecar.app.tasks import visibility as vis

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    for row in seed:
        asyncio.run(store.upsert(row))
        assert vis.caller_may_see(row, role=role, user_id=sub) or row["id"] in must_not_see or row[
            "id"
        ] not in must_see

    tok = _mint_bearer(monkeypatch, tasks_env, roles=[role], sub=sub)
    with TestClient(app_main.app) as client:
        r = client.get("/api/v1/tasks", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    ids = {t["id"] for t in r.json()["items"]}
    for tid in must_see:
        assert tid in ids, f"{role} must see {tid}, got {ids}"
    for tid in must_not_see:
        assert tid not in ids, f"{role} must NOT see {tid}, got {ids}"


def test_error_detail_redacts_planted_secret(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.tasks import publish, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)

    task = asyncio.run(
        publish.publish_task(
            kind="backup.restore",
            title={"key": "task.title.backupRestore", "params": {}},
            started_by="sara.l",
            visibility=["admin", "superadmin", "auditor"],
        )
    )
    failed = asyncio.run(
        publish.fail_task(
            task["id"],
            detail=f"restore refused: token={PLANTED_SECRET} in upstream",
            next_step={"key": "task.next.tryAgain", "params": {}},
        )
    )
    assert PLANTED_SECRET not in (failed.get("error") or {}).get("detail", "")
    assert "redact" in (failed.get("error") or {}).get("detail", "").lower() or "***" in (
        failed.get("error") or {}
    ).get("detail", "")

    stored = asyncio.run(store.get(task["id"]))
    assert stored is not None
    assert PLANTED_SECRET not in (stored.get("error") or {}).get("detail", "")


def test_measure_pct_requires_total_and_caps_until_done() -> None:
    from sidecar.app.tasks.measure import progress_pct

    assert progress_pct({"unit": "bytes", "done": 50, "total": None}, state="running") is None
    assert progress_pct({"unit": "bytes", "done": 50}, state="running") is None
    assert progress_pct({"unit": "bytes", "done": 100, "total": 100}, state="running") == 99
    assert progress_pct({"unit": "bytes", "done": 100, "total": 100}, state="done") == 100
    assert progress_pct(None, state="running") is None


def test_list_filters_state_since_mine_kind(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.tasks import store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    now = _utcnow()
    asyncio.run(
        store.upsert(
            _base_task(
                id="t-run",
                state="running",
                kind="list.import",
                started_by="sara.l",
                started_at=_iso(now - timedelta(hours=2)),
                visibility=["admin", "superadmin", "auditor", "policy_editor"],
            )
        )
    )
    asyncio.run(
        store.upsert(
            _base_task(
                id="t-old",
                state="done",
                kind="backup.create",
                started_by="other",
                started_at=_iso(now - timedelta(days=10)),
                ended_at=_iso(now - timedelta(days=10)),
                visibility=["admin", "superadmin", "auditor"],
            )
        )
    )

    tok = _mint_bearer(monkeypatch, tasks_env, roles=["admin"], sub="sara.l")
    with TestClient(app_main.app) as client:
        by_state = client.get(
            "/api/v1/tasks",
            params={"state": "running"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        mine = client.get(
            "/api/v1/tasks",
            params={"mine": "true"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        by_kind = client.get(
            "/api/v1/tasks",
            params={"kind": "list.import"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        since = client.get(
            "/api/v1/tasks",
            params={"since": "7d"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert {t["id"] for t in by_state.json()["items"]} == {"t-run"}
    assert {t["id"] for t in mine.json()["items"]} == {"t-run"}
    assert {t["id"] for t in by_kind.json()["items"]} == {"t-run"}
    assert "t-old" not in {t["id"] for t in since.json()["items"]}
    assert "t-run" in {t["id"] for t in since.json()["items"]}
