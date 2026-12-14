"""W3-S1 F-039: SIEM change stream must recover from oplog HistoryLost (gap + resume now)."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest
from pymongo.errors import OperationFailure

from sidecar.app import database as database_mod
from sidecar.app.workers import siem_forwarder as siem


class _HistoryLostStream:
    """First watch() raises HistoryLost; second yields nothing then stops."""

    def __init__(self):
        self.calls = 0
        self.kwargs_list: list[dict] = []

    def watch(self, **kwargs):
        self.calls += 1
        self.kwargs_list.append(dict(kwargs))
        if self.calls == 1:
            raise OperationFailure("Resume of change stream was not possible", code=286)

        class _Empty:
            def __aiter__(self):
                return self

            async def __anext__(self):
                raise StopAsyncIteration

            async def close(self):
                return None

        return _Empty()


@pytest.mark.asyncio
async def test_siem_history_lost_records_gap_and_resumes_without_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coll = _HistoryLostStream()
    queue: asyncio.Queue = asyncio.Queue()
    gap_events: list[dict] = []
    inbox_keys: list[str] = []

    async def fake_load(_label: str):
        return {"_data": "stale-resume-token"}

    cleared: list[str] = []

    async def fake_clear(label: str):
        cleared.append(label)

    async def capture_enqueue(q, *, label, resume_token, event):
        gap_events.append(event)
        await q.put(None)  # unblock consumer loop

    async def fake_inbox(**kwargs):
        inbox_keys.append(str(kwargs.get("key") or kwargs.get("name") or ""))

    monkeypatch.setattr(siem, "_load_resume_token", fake_load)
    monkeypatch.setattr(siem, "_clear_resume_token", fake_clear, raising=False)
    monkeypatch.setattr(siem, "_enqueue_siem_event", capture_enqueue)
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(database_mod, "shutdown_event", MagicMock(is_set=MagicMock(return_value=False)))

    # Prefer a dedicated helper if present; otherwise patch inbox upsert used by the worker.
    record_gap = getattr(siem, "_record_history_lost_gap", None)
    if callable(record_gap):
        async def wrap_gap(*args, **kwargs):
            await fake_inbox(key="siem:oplog_gap", name="siem.oplog_gap")
            return await record_gap(*args, **kwargs)

        monkeypatch.setattr(siem, "_record_history_lost_gap", wrap_gap)
    else:
        monkeypatch.setattr(
            "sidecar.app.notifications.inbox.upsert_firing",
            AsyncMock(side_effect=lambda *a, **k: fake_inbox(key=k.get("key") or (a[0] if a else ""), name=k.get("name"))),
            raising=False,
        )

    stop_after = {"n": 0}
    orig_stop = siem._siem_stop_requested

    def stop_after_second():
        stop_after["n"] += 1
        return stop_after["n"] > 2

    monkeypatch.setattr(siem, "_siem_stop_requested", stop_after_second)

    await siem._consume_insert_stream(
        coll,
        siem.REQUEST_BLOCK_PIPELINE,
        siem.siem_event_from_request,
        "requests(block)",
        queue,
    )

    assert coll.calls >= 2, "must reconnect after HistoryLost"
    assert any("resume_after" not in kw for kw in coll.kwargs_list[1:]), (
        f"after HistoryLost must resume from now (no resume_after); saw {coll.kwargs_list}"
    )
    assert cleared, "stale resume token must be cleared"
    assert any(ev.get("event_type") == "gap" for ev in gap_events), f"gap event missing: {gap_events}"
    gap = next(ev for ev in gap_events if ev.get("event_type") == "gap")
    details = gap.get("details") or {}
    assert details.get("count") in (None, "unknown", "unknown_count") or details.get("count_unknown") is True
    assert "from" in details or "since" in details or "gap_from" in details or "time_range" in details
