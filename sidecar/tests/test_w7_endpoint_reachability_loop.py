"""W7-LINUX round 3: the unreachable alert is refreshed by a leader job, not by a page being opened.

Before: ``endpoint.unreachable`` was only recomputed when someone opened the Software page
(``GET /admin/browsers/fleet``) or a heartbeat carried an ``os`` field (neither agent sends one).
Now ``endpoint_reachability_task`` runs on the background leader every
``REACHABILITY_LOOP_SECONDS`` (60 s), each pass bounded by ``REACHABILITY_PASS_TIMEOUT_SECONDS``
(20 s); a failing or slow pass is logged and the loop goes on. Publishing the same state again is
idempotent (gauge set, banner set, inbox upsert keeps state and count). The pass reads every PC in
batches: no 500 cap.
"""

from __future__ import annotations

import asyncio
import inspect
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from sidecar.app import config
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.browser_catalog import reachability

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
WINDOW = 900


def _pc(host: str, os_name: str, *, age_s: int, status: str = "active") -> dict[str, Any]:
    return {
        "device_id": f"dev-{host}",
        "hostname": host,
        "os": os_name,
        "status": status,
        "tenant_id": "global",
        "last_heartbeat": NOW - timedelta(seconds=age_s),
    }


class _Svc:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def publish(self, event_id: str, **fields: Any) -> None:
        self.calls.append((event_id, dict(fields)))


class _Store:
    """Fake pilot store: Mongo order (last heartbeat first), honours skip/limit, counts reads."""

    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self.docs = docs
        self.reads: list[tuple[int, int]] = []
        self.fail_next = 0
        self.hang_next = 0

    async def list_endpoints(self, *, tenant_id: str, skip: int = 0, limit: int = 100, status: str = "all"):
        self.reads.append((skip, limit))
        if self.fail_next:
            self.fail_next -= 1
            raise RuntimeError("mongo down")
        if self.hang_next:
            self.hang_next -= 1
            await asyncio.sleep(3600)
        rows = sorted(
            (dict(d) for d in self.docs if d.get("tenant_id", "global") == tenant_id),
            key=lambda d: d["last_heartbeat"],
            reverse=True,
        )
        return rows[skip : skip + limit]


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.notifications import service as notif_service
    from sidecar.app.pilot import store as endpoint_store

    svc = _Svc()
    fake = _Store([])
    monkeypatch.setattr(endpoint_store, "list_endpoints", fake.list_endpoints)
    monkeypatch.setattr(notif_service, "get_notification_service", lambda: svc)
    monkeypatch.setattr(reachability, "utc_now", lambda: NOW)
    monkeypatch.setattr(config, "PILOT_UNREACHABLE_SECONDS", WINDOW)
    monkeypatch.setattr(reachability, "REACHABILITY_LOOP_SECONDS", 0.01)
    monkeypatch.setattr(reachability, "REACHABILITY_PASS_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(database_mod, "shutdown_event", None)
    monkeypatch.setattr(database_mod, "background_leader", True)
    return svc, fake


async def _wait_for(pred, timeout: float = 3.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not pred():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.01)


async def _stop(task: asyncio.Task) -> None:
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


def _active(svc: _Svc) -> list[dict[str, Any]]:
    return [f for e, f in svc.calls if e == "endpoint.unreachable" and f.get("active")]


# ---------- the schedule: leader only, 60 s, 20 s ----------


def test_schedule_constants() -> None:
    src = inspect.getsource(reachability)
    assert "REACHABILITY_LOOP_SECONDS = 60" in src
    assert "REACHABILITY_PASS_TIMEOUT_SECONDS = 20" in src


def test_only_the_leader_starts_it_and_demotion_cancels_it() -> None:
    assert "endpoint_reachability" in app_main._LEADER_BACKGROUND_TASK_NAMES
    leader_src = inspect.getsource(app_main._start_leader_background_workers)
    assert "endpoint_reachability_task()" in leader_src and 'name="endpoint_reachability"' in leader_src
    # Started beside the directory drift job, never from the lifespan of every worker.
    assert leader_src.index('name="endpoint_reachability"') > leader_src.index('name="directory_drift"')
    assert "endpoint_reachability_task" not in inspect.getsource(app_main.lifespan)


@pytest.mark.asyncio
async def test_a_worker_that_is_not_the_leader_does_nothing(env, monkeypatch: pytest.MonkeyPatch) -> None:
    svc, fake = env
    fake.docs = [_pc("WIN-1", "windows", age_s=WINDOW + 60)]
    monkeypatch.setattr(database_mod, "background_leader", False)
    await asyncio.wait_for(reachability.endpoint_reachability_task(), timeout=2)
    assert svc.calls == [] and fake.reads == []


@pytest.mark.asyncio
async def test_demotion_cancels_the_running_loop(env) -> None:
    from sidecar.app import async_runtime

    task = async_runtime.create_tracked_task(
        reachability.endpoint_reachability_task(), name="endpoint_reachability"
    )
    await asyncio.sleep(0.05)
    await app_main._demote_leader_background_workers()
    assert task.cancelled()


# ---------- the alert with no page opened ----------


@pytest.mark.asyncio
async def test_silent_windows_and_linux_pcs_raise_the_alert_without_any_page(env) -> None:
    svc, fake = env
    fake.docs = [
        _pc("WIN-1", "windows", age_s=WINDOW + 60),
        _pc("ubuntu-01", "linux", age_s=WINDOW + 60),
        _pc("OK-1", "windows", age_s=30),
    ]
    task = asyncio.create_task(reachability.endpoint_reachability_task())
    try:
        await _wait_for(lambda: bool(_active(svc)))
    finally:
        await _stop(task)
    first = _active(svc)[0]
    assert first["count"] == 2
    assert "WIN-1 (Windows, last" in first["detail"] and "ubuntu-01 (Linux, last" in first["detail"]


@pytest.mark.asyncio
async def test_recovery_clears_the_alert(env) -> None:
    svc, fake = env
    fake.docs = [_pc("ubuntu-01", "linux", age_s=WINDOW + 60)]
    task = asyncio.create_task(reachability.endpoint_reachability_task())
    try:
        await _wait_for(lambda: bool(_active(svc)))
        fake.docs = [_pc("ubuntu-01", "linux", age_s=10)]
        await _wait_for(lambda: svc.calls[-1][1].get("active") is False)
    finally:
        await _stop(task)
    assert svc.calls[-1] == ("endpoint.unreachable", {"active": False, "detail": "all_reachable", "count": 0})


@pytest.mark.asyncio
async def test_a_failing_pass_does_not_kill_the_loop(env, caplog: pytest.LogCaptureFixture) -> None:
    svc, fake = env
    fake.docs = [_pc("WIN-1", "windows", age_s=WINDOW + 60)]
    fake.fail_next = 2
    task = asyncio.create_task(reachability.endpoint_reachability_task())
    try:
        await _wait_for(lambda: bool(_active(svc)))
    finally:
        await _stop(task)
    assert "endpoint reachability pass failed" in caplog.text


@pytest.mark.asyncio
async def test_a_hung_pass_is_cut_at_the_timeout_and_the_loop_goes_on(env, caplog: pytest.LogCaptureFixture) -> None:
    svc, fake = env
    fake.docs = [_pc("WIN-1", "windows", age_s=WINDOW + 60)]
    fake.hang_next = 1
    task = asyncio.create_task(reachability.endpoint_reachability_task())
    try:
        await _wait_for(lambda: bool(_active(svc)))
    finally:
        await _stop(task)
    assert "endpoint reachability pass failed" in caplog.text


@pytest.mark.asyncio
async def test_republishing_the_same_state_is_idempotent_in_the_inbox(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two passes on the same silent PC: one open inbox row, count 1, state unchanged."""
    from sidecar.app.notifications import inbox

    rows: dict[str, dict[str, Any]] = {}

    class _Coll:
        async def find_one(self, flt, proj=None):
            return rows.get(flt["_id"])

        async def update_one(self, flt, update, upsert=False):
            doc = rows.setdefault(flt["_id"], {})
            doc.update(update.get("$setOnInsert", {}) if not doc else {})
            doc.update(update.get("$set", {}))
            for k, v in update.get("$inc", {}).items():
                doc[k] = doc.get(k, 0) + v

    monkeypatch.setattr(inbox, "_coll", lambda: _Coll())
    for _ in range(2):
        await inbox.upsert_firing(
            "evt:endpoint.unreachable", source="sidecar", name="endpoint.unreachable", severity="warning",
            summary="PC unreachable: WIN-1 (Windows, last never)",
        )
    row = rows["evt:endpoint.unreachable"]
    assert row["count"] == 1 and row["state"] == inbox.OPEN


# ---------- every PC, in batches ----------


@pytest.mark.asyncio
async def test_sync_reads_every_pc_past_500_in_batches(env) -> None:
    svc, fake = env
    fresh = [_pc(f"OK-{i:04d}", "windows", age_s=30 + i % 60) for i in range(1200)]
    silent = [_pc("ubuntu-late", "linux", age_s=WINDOW + 3600), _pc("WIN-late", "windows", age_s=WINDOW + 7200)]
    fake.docs = fresh + silent
    await reachability.sync_unreachable_notification("global")
    # The two silent PCs sort last (oldest heartbeat): past row 1200, far past the old 500 cap.
    assert _active(svc)[0]["count"] == 2
    assert "ubuntu-late (Linux" in _active(svc)[0]["detail"]
    assert all(limit <= reachability.SYNC_BATCH for _skip, limit in fake.reads)
    assert [s for s, _l in fake.reads] == [0, 500, 1000]


@pytest.mark.asyncio
async def test_sync_counts_a_pc_once_when_the_order_shifts_between_batches(
    env, monkeypatch: pytest.MonkeyPatch
) -> None:
    svc, fake = env
    docs = [_pc(f"OLD-{i:04d}", "windows", age_s=WINDOW + 60 + i) for i in range(600)]
    fake.docs = docs
    real = fake.list_endpoints

    async def shifting(**kw: Any):
        page = await real(**kw)
        if kw.get("skip") == 0:
            # A heartbeat lands between batches: a newer row pushes every row one place down,
            # so row 499 is read again at the top of the next batch.
            fake.docs = [_pc("NEW-0000", "windows", age_s=5)] + docs
        return page

    from sidecar.app.pilot import store as endpoint_store

    monkeypatch.setattr(endpoint_store, "list_endpoints", shifting)
    await reachability.sync_unreachable_notification("global")
    assert _active(svc)[0]["count"] == 600
