"""siem_forwarder_loop: asyncio.wait, reconnect backoff, shutdown."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.workers import siem_forwarder as siem


class _LeaderFlag:
    """Mutable truthiness for `database.background_leader` (avoids multi-consumer bool races)."""

    def __init__(self, initial: bool = True) -> None:
        self.v = initial

    def __bool__(self) -> bool:
        return self.v


class _EmptyCS:
    def __aiter__(self):
        return self

    async def __anext__(self):
        raise StopAsyncIteration

    async def close(self) -> None:
        return None


class _BoomCS:
    def __aiter__(self):
        return self

    async def __anext__(self):
        raise RuntimeError("change stream died")

    async def close(self) -> None:
        return None



_REAL_SLEEP = asyncio.sleep


async def _yielding_sleep(*_a, **_k) -> None:
    """Instant sleep that still yields: siem.asyncio IS the global asyncio module, so a bare
    AsyncMock made every consumer loop spin without yielding and the test never finished."""
    await _REAL_SLEEP(0)


@pytest.mark.asyncio
async def test_siem_forwarder_loop_one_idle_cycle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify siem forwarder loop one idle cycle."""
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://siem-hook.test/ingest")
    ev = asyncio.Event()
    monkeypatch.setattr(database_mod, "shutdown_event", ev)
    monkeypatch.setattr(database_mod, "background_leader", _LeaderFlag(True))

    coll = MagicMock()
    coll.watch = MagicMock(return_value=_EmptyCS())
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    req = MagicMock(watch=MagicMock(return_value=_EmptyCS()))
    off = MagicMock(watch=MagicMock(return_value=_EmptyCS()))
    monkeypatch.setattr(database_mod, "mongo_collection", req)
    monkeypatch.setattr(database_mod, "offline_heavy_actions_collection", off)

    class _FakeAC:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def post(self, *_a, **_k):
            class R:
                status_code = 200

            return R()

    monkeypatch.setattr(siem.httpx, "AsyncClient", lambda **k: _FakeAC())
    r = MagicMock(set=AsyncMock(), incr=AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", r)

    async def stopper():
        await asyncio.sleep(0.05)
        ev.set()

    await asyncio.gather(siem.siem_forwarder_loop(), stopper())
    assert coll.watch.call_count >= 1


@pytest.mark.asyncio
async def test_siem_forwarder_loop_reconnect_after_stream_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify siem forwarder loop reconnect after stream error."""
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://siem-hook.test/ingest")
    stop = asyncio.Event()
    monkeypatch.setattr(database_mod, "shutdown_event", stop)
    leader = _LeaderFlag(True)
    monkeypatch.setattr(database_mod, "background_leader", leader)
    monkeypatch.setattr(siem.asyncio, "sleep", AsyncMock(side_effect=_yielding_sleep))

    n = {"w": 0}

    def _watch(*_a, **_k):
        n["w"] += 1
        if n["w"] == 1:
            return _BoomCS()
        leader.v = False
        stop.set()  # after losing leadership the loop waits to resume; only shutdown ends it
        return _EmptyCS()

    coll = MagicMock()
    coll.watch = MagicMock(side_effect=_watch)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    req = MagicMock(watch=MagicMock(return_value=_EmptyCS()))
    off = MagicMock(watch=MagicMock(return_value=_EmptyCS()))
    monkeypatch.setattr(database_mod, "mongo_collection", req)
    monkeypatch.setattr(database_mod, "offline_heavy_actions_collection", off)

    class _FakeAC:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def post(self, *_a, **_k):
            class R:
                status_code = 200

            return R()

    monkeypatch.setattr(siem.httpx, "AsyncClient", lambda **k: _FakeAC())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(set=AsyncMock(), incr=AsyncMock()))

    await siem.siem_forwarder_loop()
    assert n["w"] == 2
    siem.asyncio.sleep.assert_called()


@pytest.mark.asyncio
async def test_siem_forwarder_loop_shutdown_wins_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify siem forwarder loop shutdown wins wait."""
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://siem-hook.test/ingest")
    ev = asyncio.Event()
    monkeypatch.setattr(database_mod, "shutdown_event", ev)
    monkeypatch.setattr(database_mod, "background_leader", _LeaderFlag(True))

    coll = MagicMock()
    coll.watch = MagicMock(return_value=_EmptyCS())
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    req = MagicMock(watch=MagicMock(return_value=_EmptyCS()))
    off = MagicMock(watch=MagicMock(return_value=_EmptyCS()))
    monkeypatch.setattr(database_mod, "mongo_collection", req)
    monkeypatch.setattr(database_mod, "offline_heavy_actions_collection", off)

    class _FakeAC:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def post(self, *_a, **_k):
            class R:
                status_code = 200

            return R()

    monkeypatch.setattr(siem.httpx, "AsyncClient", lambda **k: _FakeAC())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(set=AsyncMock(), incr=AsyncMock()))

    async def runner():
        await asyncio.sleep(0.02)
        ev.set()

    await asyncio.gather(siem.siem_forwarder_loop(), runner())
    assert coll.watch.call_count >= 1
