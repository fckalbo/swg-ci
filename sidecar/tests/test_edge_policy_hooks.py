"""Edge-policy rebuild after a list change: runs on any worker, survives a held build lock."""

from __future__ import annotations

import asyncio

import pytest

from sidecar.app import config, database
from sidecar.app.edge_policy import hooks


@pytest.fixture(autouse=True)
def _fast_hooks(monkeypatch):
    monkeypatch.setattr(config, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 0)
    monkeypatch.setattr(hooks, "LOCK_RETRY_SECONDS", 0)
    monkeypatch.setattr(hooks, "LOCK_RETRY_MAX_SECONDS", 0.05, raising=False)
    hooks._pending.clear()
    hooks._rerun.clear()
    yield
    for task in list(hooks._pending.values()):
        task.cancel()
    hooks._pending.clear()
    hooks._rerun.clear()


async def _drain(tid: str = "global") -> None:
    task = hooks._pending.get(tid)
    if task is not None:
        await asyncio.wait_for(task, timeout=5)


def _stub_coverage(monkeypatch, *, change_number: int = 1, covered_after_calls: int | None = None):
    """Coverage-by-number stubs so fake builds that do not touch Redis still terminate correctly."""
    state = {"calls": 0}

    async def fake_note(tid="global"):
        return None

    async def fake_change_number(tid="global"):
        return change_number

    async def fake_covered(tid="global"):
        if covered_after_calls is None:
            return change_number if state["calls"] > 0 else 0
        return change_number if state["calls"] >= covered_after_calls else 0

    async def fake_refresh(tid="global"):
        return None

    monkeypatch.setattr(hooks, "note_pending_list_change", fake_note)
    monkeypatch.setattr(hooks, "read_change_number", fake_change_number)
    monkeypatch.setattr(hooks, "read_covered_change_number", fake_covered)
    monkeypatch.setattr(hooks, "refresh_change_lag_metric", fake_refresh)
    return state


async def test_rebuild_runs_on_a_worker_that_is_not_background_leader(monkeypatch):
    monkeypatch.setattr(database, "background_leader", False)
    state = _stub_coverage(monkeypatch)
    calls: list[str] = []

    async def fake_build(tid):
        calls.append(tid)
        state["calls"] += 1
        return {"version": 1}

    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    hooks.schedule_edge_policy_rebuild("global")
    await _drain()
    assert calls == ["global"]


async def test_rebuild_waits_for_held_build_lock_then_builds(monkeypatch):
    """Lock-held skips keep retrying until a covering build raises covered >= N."""
    results = [
        {"skipped": True, "reason": "snapshot_build_lock_held"},
        {"skipped": True, "reason": "snapshot_build_lock_held"},
        {"version": 2},
    ]
    state = _stub_coverage(monkeypatch, covered_after_calls=3)
    calls: list[str] = []

    async def fake_build(tid):
        calls.append(tid)
        state["calls"] += 1
        return results.pop(0)

    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    hooks.schedule_edge_policy_rebuild("t1")
    await _drain("t1")
    assert calls == ["t1", "t1", "t1"]


async def test_retries_until_covering_build_no_silent_give_up(monkeypatch, caplog):
    """CTO ruling: no LOCK_RETRY_ATTEMPTS / silent give-up; stop only when covered >= N."""
    assert not hasattr(hooks, "LOCK_RETRY_ATTEMPTS")
    monkeypatch.setattr(hooks, "LOCK_RETRY_MAX_SECONDS", 0.05, raising=False)
    calls: list[str] = []

    async def fake_build(tid):
        calls.append(tid)
        if len(calls) < 8:
            return {"skipped": True, "reason": "snapshot_build_lock_held"}
        return {"skipped": True, "reason": "content_unchanged", "version": 1}

    async def fake_note(tid="global"):
        return None

    async def fake_change_number(tid="global"):
        return 1

    async def fake_covered(tid="global"):
        # Uncovered until past the old give-up budget shape (8 attempts here).
        return 0 if len(calls) < 8 else 1

    async def fake_refresh(tid="global"):
        return None

    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    monkeypatch.setattr(hooks, "note_pending_list_change", fake_note, raising=False)
    monkeypatch.setattr(hooks, "read_change_number", fake_change_number, raising=False)
    monkeypatch.setattr(hooks, "read_covered_change_number", fake_covered, raising=False)
    monkeypatch.setattr(hooks, "refresh_change_lag_metric", fake_refresh, raising=False)
    # Absence of pending must NOT stop the loop (coverage is by change number only).
    async def fake_pending_open(tid="global"):
        return False

    monkeypatch.setattr(hooks, "pending_list_change_open", fake_pending_open, raising=False)

    with caplog.at_level("WARNING"):
        hooks.schedule_edge_policy_rebuild("global")
        await _drain()
    assert len(calls) >= 8, calls
    assert "gave up" not in caplog.text
    assert hooks._pending == {}


async def test_change_during_a_running_build_triggers_one_more_build(monkeypatch):
    state = _stub_coverage(monkeypatch)
    started = asyncio.Event()
    release = asyncio.Event()
    calls: list[int] = []

    async def fake_build(tid):
        calls.append(len(calls))
        state["calls"] += 1
        if len(calls) == 1:
            started.set()
            await release.wait()
        return {"version": len(calls)}

    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    hooks.schedule_edge_policy_rebuild("global")
    await asyncio.wait_for(started.wait(), timeout=5)
    # Two more changes while the first build runs: coalesced into one extra build.
    hooks.schedule_edge_policy_rebuild("global")
    hooks.schedule_edge_policy_rebuild("global")
    release.set()
    await _drain()
    assert calls == [0, 1]
    assert "global" not in hooks._pending


async def test_disabled_edge_policy_schedules_nothing(monkeypatch):
    monkeypatch.setattr(config, "EDGE_POLICY_ENABLED", False)

    async def fake_build(tid):  # pragma: no cover - must not run
        raise AssertionError("build must not run")

    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    hooks.schedule_edge_policy_rebuild("global")
    assert hooks._pending == {}


async def test_build_error_is_retried_until_covering_build_succeeds(monkeypatch, caplog):
    """A build that raises is logged and retried; pending clears only after covered >= N."""
    state = _stub_coverage(monkeypatch, change_number=1, covered_after_calls=3)
    calls: list[str] = []
    release_success = asyncio.Event()

    async def fake_build(tid):
        calls.append(tid)
        state["calls"] += 1
        if len(calls) <= 2:
            raise RuntimeError("redis down")
        await release_success.wait()
        return {"version": 1}

    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    with caplog.at_level("WARNING"):
        hooks.schedule_edge_policy_rebuild("global")
        for _ in range(200):
            if len(calls) >= 3:
                break
            await asyncio.sleep(0.01)
        assert len(calls) == 3
        assert "global" in hooks._pending
        assert "Edge policy rebuild attempt failed" in caplog.text
        assert "retrying" in caplog.text
        release_success.set()
        await _drain()
    assert "Debounced edge policy rebuild failed" not in caplog.text
    assert hooks._pending == {}
