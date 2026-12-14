"""W3-C2 F-045 / Q5: distinct 30-day proxy sources counted and warned at 100%/120%, never blocked."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import database as database_mod
from sidecar.app.licensing import seats as seats_mod
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus


class _AggCursor:
    def __init__(self, rows):
        self._rows = rows

    def __aiter__(self):
        self._it = iter(self._rows)
        return self

    async def __anext__(self):
        try:
            return next(self._it)
        except StopIteration:
            raise StopAsyncIteration from None


@pytest.mark.asyncio
async def test_count_proxy_sources_prefers_device_then_user_then_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(timezone.utc)
    rows = [
        {"_id": "d1"},  # device
        {"_id": "d2"},
        {"_id": "u:alice"},  # user without device
        {"_id": "ip:10.0.0.8"},  # address only
    ]

    coll = MagicMock()
    coll.aggregate = MagicMock(return_value=_AggCursor(rows))
    monkeypatch.setattr(database_mod, "mongo_collection", coll)

    n = await seats_mod.count_proxy_sources_30d(tenant_id="global", now=now)
    assert n == 4
    pipeline = coll.aggregate.call_args.args[0]
    assert pipeline[0]["$match"]["timestamp"]["$gte"] <= now - timedelta(days=29)


@pytest.mark.asyncio
async def test_proxy_source_warnings_at_100_and_120(monkeypatch: pytest.MonkeyPatch) -> None:
    """Quiet under cap; warn at 100%; warn again at 120%; never raises."""
    ctx = LicenseContext(status=LicenseStatus.ACTIVE, message="ok")
    monkeypatch.setattr(seats_mod, "count_named_seats", AsyncMock(return_value=1))
    monkeypatch.setattr(seats_mod, "effective_max_users", lambda _ctx: 10)

    # under
    monkeypatch.setattr(seats_mod, "count_proxy_sources_30d", AsyncMock(return_value=5))
    util = await seats_mod.proxy_source_utilization(ctx)
    assert util["active"] == 5
    assert util["max"] == 10
    assert util["warnings"] == []

    # at 100%
    monkeypatch.setattr(seats_mod, "count_proxy_sources_30d", AsyncMock(return_value=10))
    util = await seats_mod.proxy_source_utilization(ctx)
    assert "at_100" in util["warnings"]
    assert "at_120" not in util["warnings"]

    # at 120%
    monkeypatch.setattr(seats_mod, "count_proxy_sources_30d", AsyncMock(return_value=12))
    util = await seats_mod.proxy_source_utilization(ctx)
    assert "at_100" in util["warnings"]
    assert "at_120" in util["warnings"]

    # assert_seat_available still only cares about named seats (never blocks browsing)
    monkeypatch.setattr(seats_mod, "count_named_seats", AsyncMock(return_value=1))
    monkeypatch.setattr(seats_mod, "resolve_license_context", AsyncMock(return_value=ctx))
    monkeypatch.setattr(seats_mod, "effective_max_users", lambda _c: 10)
    out = await seats_mod.assert_seat_available()
    assert out["active"] == 1


@pytest.mark.asyncio
async def test_proxy_source_aggregate_failure_is_unavailable_not_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Quiet path stays under-cap with a real count; firing: store failure must not look like 0."""
    ctx = LicenseContext(status=LicenseStatus.ACTIVE, message="ok")
    monkeypatch.setattr(seats_mod, "effective_max_users", lambda _ctx: 10)

    coll = MagicMock()
    coll.aggregate = MagicMock(side_effect=RuntimeError("mongo aggregate blew up"))
    monkeypatch.setattr(database_mod, "mongo_collection", coll)

    util = await seats_mod.proxy_source_utilization(ctx)
    assert util.get("unavailable") is True
    assert util.get("status") == "unavailable"
    assert util.get("active") is None
    assert util.get("warnings") == []
    assert "at_100" not in (util.get("warnings") or [])
    assert "at_120" not in (util.get("warnings") or [])
