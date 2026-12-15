"""W4-TASKS round-7 review fixes (CTO): cancel audit after a refused write, finished-only eviction, TTL ensure retry."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from sidecar.tests.test_w4_tasks_r7 import _base_row, _iso_now, tasks_env  # noqa: F401  (fixture)


def test_cancel_refused_by_peer_terminal_write_is_not_audited(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    """P2: get() saw running, a peer finished the task, the store keeps done -> no cancel, no audit."""
    from sidecar.app.tasks import publish
    from sidecar.app.tasks import store as task_store

    _tmp, _redis, _ca, coll = tasks_env
    store = task_store.TaskStore(host_dir=None)
    task_store.reset_store_for_tests(store)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    asyncio.run(store.upsert(_base_row(id="t-toctou", state="running", cancellable=True)))
    stale = dict(coll.docs["t-toctou"])  # what get() returned before the peer write
    stale["id"] = "t-toctou"
    asyncio.run(store.upsert(_base_row(id="t-toctou", state="done", ended_at=_iso_now(), cancellable=False)))

    async def stale_get(_tid: str) -> dict[str, Any]:
        row = dict(stale)
        row["state"] = "running"
        row["cancellable"] = True
        return row

    monkeypatch.setattr(store, "get", stale_get)
    audits: list[tuple] = []

    async def record_audit(*args, **kwargs):
        audits.append((args, kwargs))

    monkeypatch.setattr(publish, "_audit", record_audit)
    out = asyncio.run(publish.cancel_task("t-toctou", cancelled_by="sara.l", tenant_id="t-acme"))
    assert out is None
    assert audits == []
    assert coll.docs["t-toctou"]["state"] == "done"


def test_row_cap_never_evicts_live_tasks(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    """P3: over the cap, only finished rows are dropped (oldest first); running/waiting rows stay."""
    from sidecar.app.tasks import store as task_store

    _tmp, _redis, _ca, coll = tasks_env
    monkeypatch.setattr(task_store, "ROW_CAP", 3)
    store = task_store.TaskStore(host_dir=None)
    task_store.reset_store_for_tests(store)
    for i in range(3):
        asyncio.run(store.upsert(_base_row(id=f"live-{i}", state="running")))
    asyncio.run(store.upsert(_base_row(id="done-old", state="done", ended_at="2026-12-01T00:00:00Z")))
    asyncio.run(store.upsert(_base_row(id="done-new", state="done", ended_at=_iso_now())))
    ids = set(coll.docs)
    assert {"live-0", "live-1", "live-2"} <= ids
    assert "done-old" not in ids
    assert "done-new" not in ids  # cap 3 is fully taken by live rows: both finished rows go


def test_ttl_index_failure_is_retried_later(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    """P3: a failed TTL ensure is retried after the back-off, not marked done forever."""
    from sidecar.app import database
    from sidecar.app.tasks import store as task_store

    _tmp, _redis, _ca, coll = tasks_env
    calls = {"n": 0}

    async def flaky_ensure(*_a, **_k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("mongo busy")

    monkeypatch.setattr(database, "ensure_ttl_index", flaky_ensure)
    store = task_store.TaskStore(host_dir=None)
    asyncio.run(store._ensure_indexes(coll))
    assert store._indexes_ensured is False
    asyncio.run(store._ensure_indexes(coll))  # inside back-off: no second attempt yet
    assert calls["n"] == 1
    store._indexes_retry_at = 0.0
    asyncio.run(store._ensure_indexes(coll))
    assert calls["n"] == 2
    assert store._indexes_ensured is True


def test_row_cap_keeps_live_tasks_even_above_the_cap(tasks_env, monkeypatch: pytest.MonkeyPatch) -> None:
    """P3: live rows alone above the cap -> nothing is evicted (old code dropped the oldest running task)."""
    from sidecar.app.tasks import store as task_store

    _tmp, _redis, _ca, coll = tasks_env
    monkeypatch.setattr(task_store, "ROW_CAP", 3)
    store = task_store.TaskStore(host_dir=None)
    task_store.reset_store_for_tests(store)
    for i in range(4):
        asyncio.run(store.upsert(_base_row(id=f"live-{i}", state="running")))
    assert {f"live-{i}" for i in range(4)} <= set(coll.docs)
