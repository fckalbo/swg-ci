"""P2: unread sync_held must be null (unknown), never false."""

from __future__ import annotations

import pytest

from sidecar.app.notifications import inbox
from sidecar.app.ztna import routes as ztna_routes


@pytest.mark.asyncio
async def test_sync_held_none_when_inbox_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(inbox, "_coll", lambda: None)
    assert await ztna_routes._sync_held_active() is None


@pytest.mark.asyncio
async def test_sync_held_none_on_read_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Boom:
        async def find_one(self, *_a, **_k):
            raise RuntimeError("mongo down")

    monkeypatch.setattr(inbox, "_coll", lambda: _Boom())
    assert await ztna_routes._sync_held_active() is None


@pytest.mark.asyncio
async def test_sync_held_false_when_row_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Coll:
        async def find_one(self, *_a, **_k):
            return None

    monkeypatch.setattr(inbox, "_coll", lambda: _Coll())
    assert await ztna_routes._sync_held_active() is False


@pytest.mark.asyncio
async def test_sync_held_true_when_open(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Coll:
        async def find_one(self, *_a, **_k):
            return {"_id": "evt:identity.sync_held", "state": inbox.OPEN}

    monkeypatch.setattr(inbox, "_coll", lambda: _Coll())
    assert await ztna_routes._sync_held_active() is True
