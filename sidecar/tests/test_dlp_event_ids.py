"""W2-D F-040: DLP events use UUID ids; same-millisecond events both store; user is the PC."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app.dlp import verdict as verdict_mod


class _Coll:
    def __init__(self) -> None:
        self.docs: list[dict] = []
        self._seen: set[str] = set()

    async def insert_one(self, doc):
        from pymongo.errors import DuplicateKeyError

        cid = doc["correlation_id"]
        if cid in self._seen:
            raise DuplicateKeyError("dup")
        self._seen.add(cid)
        self.docs.append(dict(doc))


@pytest.mark.asyncio
async def test_same_millisecond_events_both_stored(monkeypatch):
    coll = _Coll()
    monkeypatch.setattr(verdict_mod.database, "dlp_events_collection", coll)
    monkeypatch.setattr(verdict_mod, "put_evidence_blob", AsyncMock(return_value=None))

    await verdict_mod.settle_dlp_event(
        correlation_id="tap-same",
        tenant_id="global",
        lic_id="open-core",
        user_id="PC\\alice",
        channel="web",
        verdict="BLOCK",
        event_id="e1",
    )
    # Second event with colliding correlation_id retries with a new id and is kept.
    await verdict_mod.settle_dlp_event(
        correlation_id="tap-same",
        tenant_id="global",
        lic_id="open-core",
        user_id="PC\\bob",
        channel="web",
        verdict="BLOCK",
        event_id="e2",
    )
    assert len(coll.docs) == 2
    assert coll.docs[0]["event_id"]
    assert coll.docs[1]["event_id"]
    assert coll.docs[0]["correlation_id"] != coll.docs[1]["correlation_id"]


@pytest.mark.asyncio
async def test_dlp_user_is_pc_not_proxy(monkeypatch):
    coll = _Coll()
    monkeypatch.setattr(verdict_mod.database, "dlp_events_collection", coll)
    monkeypatch.setattr(verdict_mod, "put_evidence_blob", AsyncMock(return_value=None))
    await verdict_mod.settle_dlp_event(
        correlation_id="tap-user",
        tenant_id="global",
        lic_id="open-core",
        user_id="DESKTOP-1\\samira",
        channel="web",
        verdict="BLOCK",
        client_ip="10.1.1.1",
    )
    assert coll.docs[0]["user_id"] == "DESKTOP-1\\samira"
    assert coll.docs[0]["user_id"] != "envoy-wasm"
