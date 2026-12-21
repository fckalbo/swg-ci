"""LABA-11 (review 4 P4): directory_drift_task stops its reachability task and waits for it.

The reachability loop runs beside the drift loop on the background leader. When the drift task
ends (leader demotion cancels it, or shutdown returns from it), the reachability task must have
finished too, its own clean-up included, before directory_drift_task returns: no task left
pending on the loop.
"""

from __future__ import annotations

import asyncio

import pytest

from sidecar.app.directory_sync import loop as drift_loop
from sidecar.app.directory_sync import reachability


def _fake_reachability(state: dict):
    async def _loop() -> None:
        state["started"] = True
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0)  # clean-up that needs the loop: only done if the task is awaited
            state["cleaned"] = True

    return _loop


def _reach_tasks() -> list[asyncio.Task]:
    return [t for t in asyncio.all_tasks() if t.get_name() == "directory_reachability" and not t.done()]


@pytest.mark.asyncio
async def test_cancel_waits_for_the_reachability_task(monkeypatch: pytest.MonkeyPatch) -> None:
    state: dict = {}
    monkeypatch.setattr(reachability, "reachability_loop", _fake_reachability(state))

    async def _forever() -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(drift_loop, "_directory_drift_loop", _forever)
    task = asyncio.create_task(drift_loop.directory_drift_task())
    for _ in range(5):
        await asyncio.sleep(0)
    assert state.get("started") is True

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert state.get("cleaned") is True, "directory_drift_task returned before its reachability task stopped"
    assert _reach_tasks() == []


@pytest.mark.asyncio
async def test_normal_return_waits_for_the_reachability_task(monkeypatch: pytest.MonkeyPatch) -> None:
    state: dict = {}
    monkeypatch.setattr(reachability, "reachability_loop", _fake_reachability(state))

    async def _returns() -> None:
        for _ in range(3):
            await asyncio.sleep(0)

    monkeypatch.setattr(drift_loop, "_directory_drift_loop", _returns)
    await drift_loop.directory_drift_task()
    assert state.get("cleaned") is True, "directory_drift_task returned before its reachability task stopped"
    assert _reach_tasks() == []
