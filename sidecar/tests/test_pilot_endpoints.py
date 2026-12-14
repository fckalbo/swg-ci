"""Tests for pilot endpoint enrollment and seat limits."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app.pilot import store


@pytest.mark.asyncio
async def test_enroll_rejects_invalid_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store, "sweep_stale_endpoints", AsyncMock())
    monkeypatch.setattr(store, "_consume_enrollment_code", AsyncMock(return_value=None))
    with pytest.raises(ValueError, match="invalid"):
        await store.enroll_device(raw_code="bad", hostname="h1", os_name="linux")


@pytest.mark.asyncio
async def test_enroll_seat_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store, "sweep_stale_endpoints", AsyncMock())
    monkeypatch.setattr(store, "replace_active_hostname_siblings", AsyncMock(return_value=[]))
    monkeypatch.setattr(
        store,
        "_consume_enrollment_code",
        AsyncMock(return_value={"code_id": "c1", "tenant_id": "global"}),
    )
    monkeypatch.setattr(store, "count_active_endpoints", AsyncMock(return_value=50))

    class _Payload:
        max_endpoints = 50

    class _Ctx:
        payload = _Payload()

    monkeypatch.setattr("sidecar.app.licensing.store.resolve_license_context", AsyncMock(return_value=_Ctx()))
    with pytest.raises(PermissionError, match="seat"):
        await store.enroll_device(raw_code="validcode", hostname="h1", os_name="linux")


@pytest.mark.asyncio
async def test_count_active_endpoints_filters_stale(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = MagicMock()
    coll.count_documents = AsyncMock(return_value=3)
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)
    n = await store.count_active_endpoints(tenant_id="global")
    assert n == 3
    assert coll.count_documents.await_count == 1
    q = coll.count_documents.await_args.args[0]
    assert q["status"] == "active"
    assert "last_heartbeat" in q


@pytest.mark.asyncio
async def test_sweep_stale_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = MagicMock()
    coll.update_many = AsyncMock(return_value=MagicMock(modified_count=2))
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)
    n = await store.sweep_stale_endpoints()
    assert n == 2
