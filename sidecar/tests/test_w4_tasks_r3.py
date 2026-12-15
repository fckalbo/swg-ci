"""W4-TASKS round 3: CA task id per change, terminal guard, redaction, host id, system cancel."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_tasks_mongo import install_tasks_mongo
from sidecar.tests.test_logs_api import _FakeRedis, _mint_bearer, _patch_lifespan_deps

PLANTED_TOKEN = "sk-live-PLANTED_R3_TOKEN_ccddee"
PLANTED_PASSWORD = "password=SuperSecretR3Value42"
PLANTED_BEARER = "Bearer planted-r3-bearer-token-yy"
PLANTED_PEM = "-----BEGIN PRIVATE KEY-----\nPLANTED_R3_PRIVATE_KEY_MATERIAL\n-----END PRIVATE KEY-----"
PLANTED_AKIA = "AKIAIOSFODNN7EXAMPLE"
PLANTED_API_KEY = "api_key=r3_api_key_planted_xyz"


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
    for secret in (
        PLANTED_TOKEN,
        "SuperSecretR3Value42",
        "planted-r3-bearer-token-yy",
        "PLANTED_R3_PRIVATE_KEY_MATERIAL",
        PLANTED_AKIA,
        "r3_api_key_planted_xyz",
    ):
        assert secret not in text, f"planted secret leaked in {text!r}"


def test_ca_task_id_one_per_staged_change_not_per_admin() -> None:
    from sidecar.app.tasks.adapters import ca_task_id

    a1 = ca_task_id(staged_at="2026-12-14T10:00:00Z")
    a2 = ca_task_id(staged_at="2026-12-14T11:00:00Z")
    assert a1 != a2
    # Same staged identity → same id regardless of which admin later confirms/aborts.
    assert ca_task_id(staged_at="2026-12-14T10:00:00Z") == a1
    fp = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
    assert ca_task_id(fingerprint=fp) == ca_task_id(fingerprint=fp)
    assert ca_task_id(fingerprint=fp) != a1


def test_two_ca_changes_same_admin_two_rows_first_stays_terminal(
    tasks_env, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from sidecar.app.tasks import adapters, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)

    id1 = adapters.ca_task_id(staged_at="2026-12-14T10:00:00Z")
    id2 = adapters.ca_task_id(staged_at="2026-12-14T12:00:00Z")
    assert id1 != id2

    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=id1,
            started_by="sara.l",
            status="running",
            title_key="task.title.caChange",
        )
    )
    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=id1,
            started_by="sara.l",
            status="done",
            message="confirmed",
        )
    )
    first = asyncio.run(store.get(id1))
    assert first is not None
    assert first["state"] == "done"
    ended = first.get("ended_at")
    assert ended

    # A later "running" for the same id must be refused; terminal row stays terminal.
    with caplog.at_level(logging.WARNING):
        asyncio.run(
            adapters.publish_job_as_task(
                kind="ca.change",
                job_id=id1,
                started_by="sara.l",
                status="running",
            )
        )
    first_again = asyncio.run(store.get(id1))
    assert first_again["state"] == "done"
    assert first_again.get("ended_at") == ended

    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=id2,
            started_by="sara.l",
            status="running",
            title_key="task.title.caChange",
        )
    )
    second = asyncio.run(store.get(id2))
    assert second is not None
    assert second["state"] == "running"
    assert second["id"] != first_again["id"]

    src = Path(__file__).resolve().parents[1] / "app" / "certificates.py"
    text = src.read_text(encoding="utf-8")
    # start / confirm / abort must derive ca_task_id from staged identity, not user alone.
    for marker in ("ca_rotate_start", "ca_rotate_confirm", "ca_rotate_abort"):
        assert marker in text
    assert "ca_task_id(" in text
    # Must pass staged_at or fingerprint (not only the user id).
    assert "staged_at=" in text or "fingerprint=" in text
    assert 'ca_task_id(principal.user_id' not in text
    assert 'ca_task_id(principal.user_id or "admin")' not in text


def test_adapter_unknown_status_on_new_row_fails_not_known(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sidecar.app.tasks import adapters, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    job_id = "job-new-vanished"
    asyncio.run(
        adapters.publish_job_as_task(
            kind="list.import",
            job_id=job_id,
            started_by="sara.l",
            status="vanished",
            message="redis key missing",
        )
    )
    row = asyncio.run(store.get(job_id))
    assert row is not None
    assert row["state"] == "failed"
    detail = (row.get("error") or {}).get("detail") or ""
    assert "not_known: unreadable job status" in detail
    assert "vanished" in detail


def test_redaction_result_measure_scope_complete_and_fail_next(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sidecar.app.tasks import publish, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)

    created = asyncio.run(
        publish.publish_task(
            kind="backup.create",
            title={"key": "task.title.backupCreate", "params": {"note": PLANTED_BEARER}},
            started_by="sara.l",
            measure={"unit": f"bytes {PLANTED_PASSWORD}", "done": 1, "total": 2, "label": PLANTED_TOKEN},
            scope={"path": f"/tmp/{PLANTED_AKIA}", "note": PLANTED_API_KEY},
            now={"key": "task.now.started", "params": {"hint": PLANTED_PEM}},
        )
    )
    _assert_no_planted(created.get("title"))
    _assert_no_planted(created.get("measure"))
    _assert_no_planted(created.get("scope"))
    _assert_no_planted(created.get("now"))

    done = asyncio.run(
        publish.complete_task(
            created["id"],
            result={"summary": f"ok {PLANTED_TOKEN}", "nested": {"msg": PLANTED_PASSWORD}},
        )
    )
    _assert_no_planted(done.get("result"))
    stored = asyncio.run(store.get(created["id"]))
    _assert_no_planted(stored.get("result"))

    failed_base = asyncio.run(
        publish.publish_task(
            kind="backup.restore",
            title={"key": "task.title.backupRestore", "params": {}},
            started_by="sara.l",
        )
    )
    failed = asyncio.run(
        publish.fail_task(
            failed_base["id"],
            detail=f"boom {PLANTED_TOKEN}",
            next_step={
                "key": "task.next.tryAgain",
                "params": {"hint": PLANTED_BEARER, "secret": PLANTED_PEM},
            },
        )
    )
    _assert_no_planted((failed.get("error") or {}).get("detail"))
    _assert_no_planted((failed.get("error") or {}).get("next"))

    tok = _mint_bearer(monkeypatch, tasks_env, roles=["admin"], sub="sara.l")
    with TestClient(app_main.app) as client:
        r = client.get(f"/api/v1/tasks/{created['id']}", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    _assert_no_planted(r.json())


def test_host_import_rejects_unsafe_filenames(tmp_path: Path) -> None:
    from sidecar.app.tasks import host_import

    tasks_dir = tmp_path / "tasks"
    tasks_dir.mkdir()
    good = {
        "id": "t-safe1",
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
    (tasks_dir / "t-safe1.json").write_text(json.dumps(good), encoding="utf-8")
    # Crafted names that must never be imported as task ids.
    for name in ("..x.json", "a_b.json"):
        # Valid-looking stems that still fail id rules when unsafe: we also plant
        # an id field that tries path escape when stem is otherwise fine.
        pass
    # Valid file but payload id tries to escape / is absolute / empty / nested.
    for bad_id, fname in (
        ("../x", "escape1.json"),
        ("a/b", "slash1.json"),
        ("/abs/id", "abs1.json"),
        ("", "emptyid.json"),
        ("..", "dotdot.json"),
    ):
        payload = dict(good)
        payload["id"] = bad_id
        (tasks_dir / fname).write_text(json.dumps(payload), encoding="utf-8")

    result = host_import.import_host_tasks(tasks_dir)
    assert result.imported == 1
    assert any(t.get("id") == "t-safe1" for t in result.tasks)
    assert result.skipped >= 4
    for t in result.tasks:
        assert ".." not in t["id"]
        assert "/" not in t["id"]


def test_system_cancel_does_not_mutate_cancellable_flag(
    tasks_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sidecar.app.tasks import adapters, publish, store as task_store

    store = task_store.TaskStore()
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    job_id = "job-sys-cancel-1"
    asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=job_id,
            started_by="sara.l",
            status="running",
            cancellable=False,
        )
    )
    row = asyncio.run(store.get(job_id))
    assert row is not None
    assert row.get("cancellable") is False

    # Adapter abort path must cancel without flipping cancellable=True first.
    cancelled = asyncio.run(
        adapters.publish_job_as_task(
            kind="ca.change",
            job_id=job_id,
            started_by="sara.l",
            status="cancelled",
            message="aborted",
        )
    )
    assert cancelled["state"] == "cancelled"
    assert cancelled.get("cancellable") is False
    # Row must never have been left cancellable=True for the user /cancel route.
    mid = asyncio.run(store.get(job_id))
    assert mid.get("cancellable") is False

    # User cancel route still requires cancellable.
    other = asyncio.run(
        publish.publish_task(
            kind="report.export",
            title={"key": "task.title.reportExport", "params": {}},
            started_by="sara.l",
            cancellable=False,
            task_id="job-user-cancel-blocked",
        )
    )
    assert other.get("cancellable") is False
    denied = asyncio.run(
        publish.cancel_task("job-user-cancel-blocked", cancelled_by="sara.l")
    )
    assert denied is None
    # Explicit system cancel works and audits the actor.
    sys_cancelled = asyncio.run(
        publish.cancel_task(
            "job-user-cancel-blocked",
            cancelled_by="system:adapter",
            system=True,
        )
    )
    assert sys_cancelled is not None
    assert sys_cancelled["state"] == "cancelled"
