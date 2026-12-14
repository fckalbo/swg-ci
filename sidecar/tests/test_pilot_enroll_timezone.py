"""Timezone-safe enrollment code consumption."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from sidecar.app.util.timezone import utc_aware


def test_utc_aware_handles_naive_datetime() -> None:
    naive = datetime(2026, 6, 23, 12, 0, 0)
    aware = utc_aware(naive)
    assert aware is not None
    assert aware.tzinfo == timezone.utc


@pytest.mark.asyncio
async def test_consume_enrollment_code_naive_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Naive Mongo expires_at must not raise when compared to aware now."""
    from unittest.mock import AsyncMock, MagicMock

    from sidecar.app.pilot import store

    naive_future = datetime(2099, 1, 1, 0, 0, 0)
    doc = {
        "_id": "id1",
        "code_hash": store._hash_code("validcode12"),
        "revoked": False,
        "expires_at": naive_future,
        "uses": 0,
        "max_uses": 1,
        "tenant_id": "global",
        "code_id": "c1",
    }
    coll = MagicMock()
    coll.find_one = AsyncMock(return_value=doc)
    coll.find_one_and_update = AsyncMock(return_value=doc)
    monkeypatch.setattr(store, "_codes_coll", lambda: coll)
    out = await store._consume_enrollment_code("validcode12")
    assert out is not None
    coll.find_one_and_update.assert_awaited_once()


@pytest.mark.asyncio
async def test_concurrent_enrolments_never_exceed_max_uses(monkeypatch: pytest.MonkeyPatch) -> None:
    """P7: 10 PCs racing on a 3-use deployment code — exactly 3 get in (atomic claim)."""
    import asyncio

    from sidecar.app.pilot import store

    doc = {"_id": "id1", "code_hash": store._hash_code("deploycode1"), "revoked": False,
           "expires_at": datetime(2099, 1, 1, tzinfo=timezone.utc), "uses": 0, "max_uses": 3,
           "tenant_id": "global", "code_id": "c1"}

    class Coll:
        async def find_one(self, q):
            await asyncio.sleep(0)  # let every caller read "uses: 0" first (the old race)
            return dict(doc)

        async def find_one_and_update(self, q, upd):
            await asyncio.sleep(0)
            if doc["uses"] < doc["max_uses"]:  # what the $expr filter does in Mongo, atomically
                doc["uses"] += 1
                return dict(doc)
            return None

    monkeypatch.setattr(store, "_codes_coll", lambda: Coll())
    results = await asyncio.gather(*(store._consume_enrollment_code("deploycode1") for _ in range(10)))
    assert sum(r is not None for r in results) == 3 and doc["uses"] == 3
