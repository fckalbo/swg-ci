"""Traffic retention janitor (H6-21)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.workers import traffic_janitor as tj_mod


@pytest.mark.asyncio
async def test_traffic_janitor_deletes_in_batches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Leader janitor deletes Mongo request docs in bounded batches."""
    monkeypatch.setattr(config_mod, "TRAFFIC_RETENTION_DAYS", 30)
    monkeypatch.setattr(config_mod, "TRAFFIC_JANITOR_BATCH_SIZE", 2)
    monkeypatch.setattr(config_mod, "TRAFFIC_JANITOR_BATCH_PAUSE_SECONDS", 0)
    monkeypatch.setattr(database_mod, "background_leader", True)

    coll = MagicMock()
    ids_batches = [[{"_id": 1}, {"_id": 2}], [{"_id": 3}], []]

    def fake_find(*_a, **_k):
        batch = ids_batches.pop(0)

        class Cursor:
            def limit(self, _n):
                return self

            def __aiter__(self):
                self._iter = iter(batch)
                return self

            async def __anext__(self):
                try:
                    return next(self._iter)
                except StopIteration:
                    raise StopAsyncIteration from None

        return Cursor()

    coll.find = MagicMock(side_effect=fake_find)
    coll.delete_many = AsyncMock(return_value=MagicMock(deleted_count=2))
    monkeypatch.setattr(database_mod, "mongo_collection", coll)

    async def fake_sleep(_seconds: float) -> None:
        database_mod.background_leader = False

    monkeypatch.setattr(tj_mod.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(database_mod, "sleep_with_leader_check", AsyncMock(return_value=False))

    await tj_mod.traffic_janitor_task()

    assert coll.delete_many.await_count == 2
    filt = coll.delete_many.await_args_list[0].args[0]
    cutoff = coll.find.call_args_list[0].args[0]["timestamp"]["$lt"]
    assert isinstance(cutoff, datetime)
    assert cutoff.tzinfo is not None
    assert cutoff < datetime.now(timezone.utc) - timedelta(days=29)
    assert "$in" in filt["_id"]


@pytest.mark.asyncio
async def test_traffic_janitor_exits_when_not_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Janitor exits immediately when worker is not background leader."""
    monkeypatch.setattr(database_mod, "background_leader", False)
    coll = MagicMock()
    coll.find = MagicMock()
    coll.delete_many = AsyncMock()
    monkeypatch.setattr(database_mod, "mongo_collection", coll)
    monkeypatch.setattr(tj_mod.asyncio, "sleep", AsyncMock())
    await tj_mod.traffic_janitor_task()
    coll.find.assert_not_called()
    coll.delete_many.assert_not_awaited()
