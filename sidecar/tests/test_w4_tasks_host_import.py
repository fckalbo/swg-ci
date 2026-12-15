"""W4-TASKS: host task records under /var/lib/amastan/tasks (D-3).

Failing first: sidecar imports read-only; malformed/oversized skipped with a count;
sidecar never writes host task files.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest


def test_host_import_reads_valid_skips_bad(tmp_path: Path) -> None:
    from sidecar.app.tasks import host_import

    tasks_dir = tmp_path / "tasks"
    tasks_dir.mkdir()
    good = {
        "id": "t-host1",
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
        "leave": ["page_ok", "no_power_off"],
        "cancellable": False,
        "result": None,
        "error": None,
        "scope": None,
        "visibility": ["admin", "superadmin", "auditor"],
        "source": "host",
    }
    (tasks_dir / "t-host1.json").write_text(json.dumps(good), encoding="utf-8")
    (tasks_dir / "broken.json").write_text("{not-json", encoding="utf-8")
    huge = tasks_dir / "huge.json"
    huge.write_bytes(b"{" + b"x" * (host_import.MAX_HOST_TASK_BYTES + 10) + b"}")
    (tasks_dir / "not-a-dict.json").write_text("[1,2,3]", encoding="utf-8")

    result = host_import.import_host_tasks(tasks_dir)
    assert result.imported == 1
    assert result.skipped >= 3
    assert any(t.get("id") == "t-host1" for t in result.tasks)
    assert all(t.get("source") == "host" for t in result.tasks)


def test_host_import_never_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.tasks import host_import

    tasks_dir = tmp_path / "tasks"
    tasks_dir.mkdir()
    (tasks_dir / "t-ro.json").write_text(
        json.dumps(
            {
                "id": "t-ro",
                "kind": "disk.encrypt",
                "title": {"key": "task.title.diskEncrypt", "params": {}},
                "started_by": "appliance",
                "started_at": "2026-12-11T14:02:10Z",
                "updated_at": "2026-12-11T14:02:51Z",
                "ended_at": None,
                "state": "running",
                "waiting_on": None,
                "now": {"key": "task.now.encrypting", "params": {}},
                "steps": [],
                "measure": None,
                "leave": ["no_power_off"],
                "cancellable": False,
                "result": None,
                "error": None,
                "scope": None,
                "visibility": ["admin", "superadmin", "auditor"],
                "source": "host",
            }
        ),
        encoding="utf-8",
    )

    writes: list[str] = []

    real_open = Path.open

    def guarded_open(self: Path, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        if isinstance(mode, str) and any(c in mode for c in "wxa+"):
            writes.append(f"{self}:{mode}")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded_open)
    monkeypatch.setattr(Path, "write_text", MagicMock(side_effect=AssertionError("write_text")))
    monkeypatch.setattr(Path, "write_bytes", MagicMock(side_effect=AssertionError("write_bytes")))
    monkeypatch.setattr(Path, "unlink", MagicMock(side_effect=AssertionError("unlink")))

    result = host_import.import_host_tasks(tasks_dir)
    assert result.imported == 1
    assert writes == []


def test_store_merges_host_tasks_read_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    from sidecar.app import database as database_mod
    from sidecar.app.tasks import host_import, store as task_store
    from sidecar.tests.fake_tasks_mongo import install_tasks_mongo

    install_tasks_mongo(monkeypatch, database_mod)
    tasks_dir = tmp_path / "tasks"
    tasks_dir.mkdir()
    (tasks_dir / "t-host2.json").write_text(
        json.dumps(
            {
                "id": "t-host2",
                "kind": "images.load",
                "title": {"key": "task.title.imagesLoad", "params": {}},
                "started_by": "appliance",
                "started_at": "2026-12-11T14:02:10Z",
                "updated_at": "2026-12-11T14:02:51Z",
                "ended_at": None,
                "state": "waiting",
                "waiting_on": {"key": "task.wait.turn", "params": {}},
                "now": {"key": "task.now.loadingImages", "params": {}},
                "steps": [],
                "measure": {"unit": "images", "done": 3, "total": 10},
                "leave": ["page_ok"],
                "cancellable": False,
                "result": None,
                "error": None,
                "scope": None,
                "visibility": ["admin", "superadmin", "auditor"],
                "source": "host",
            }
        ),
        encoding="utf-8",
    )

    store = task_store.TaskStore(host_dir=tasks_dir)
    n = asyncio.run(store.refresh_host_tasks())
    assert n >= 1
    got = asyncio.run(store.get("t-host2"))
    assert got is not None
    assert got["source"] == "host"
    # Sidecar must not offer cancel for host records it cannot cancel.
    assert got.get("cancellable") is False
