"""Pilot enroll/heartbeat license gates when SWG_LICENSE_ENFORCE_DATA_PLANE=1."""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.licensing.schema import LicenseContext, LicensePayload, LicenseStatus
from sidecar.app.pilot import routes as pilot_routes
from sidecar.app.pilot import store as pilot_store


def _active_ctx() -> LicenseContext:
    now = int(time.time())
    payload = LicensePayload(
        lic_id="lic-pilot-test",
        deployment_id="dep-test",
        tenant_id="global",
        issued_at=now - 3600,
        expires_at=now + 86400,
        max_endpoints=50,
        enabled_features=["email_filtering"],
        jti="pilot-gate-jti",
    )
    return LicenseContext(status=LicenseStatus.ACTIVE, payload=payload, verified_at=now, message="active")


@pytest.mark.asyncio
async def test_enforce_pilot_license_missing_returns_402(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.licensing import guard

    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", True)

    async def _missing(*_a: Any, **_k: Any) -> LicenseContext:
        return LicenseContext(status=LicenseStatus.MISSING, message="No active license in Redis")

    monkeypatch.setattr(guard, "resolve_license_context", _missing)
    with pytest.raises(Exception) as exc:
        await guard.enforce_pilot_license()
    assert getattr(exc.value, "status_code", None) == 402


@pytest.mark.asyncio
async def test_heartbeat_license_expired_marks_seat_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", True)
    monkeypatch.setattr(
        pilot_routes,
        "enforce_pilot_license",
        AsyncMock(
            side_effect=HTTPException(
                status_code=403,
                detail={"code": LicenseStatus.EXPIRED.value, "message": "License expired"},
            )
        ),
    )
    monkeypatch.setattr(pilot_routes.store, "mark_seat_license_invalid", AsyncMock())
    monkeypatch.setattr(pilot_routes.store, "record_heartbeat", AsyncMock(return_value=True))

    device = {"device_id": "dev-1", "tenant_id": "global"}
    req = Request({"type": "http", "headers": [], "client": ("192.168.122.21", 9)})
    with pytest.raises(HTTPException) as exc:
        await pilot_routes.pilot_heartbeat(req, device=device)
    assert exc.value.status_code == 403
    pilot_routes.store.mark_seat_license_invalid.assert_awaited_once_with(
        device_id="dev-1",
        tenant_id="global",
    )
    pilot_routes.store.record_heartbeat.assert_not_awaited()


@pytest.mark.asyncio
async def test_heartbeat_success_sets_seat_license_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", True)
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock(return_value=_active_ctx()))
    record = AsyncMock(return_value=True)
    monkeypatch.setattr(pilot_routes.store, "record_heartbeat", record)

    req = Request({"type": "http", "headers": [], "client": ("192.168.122.21", 9)})
    out = await pilot_routes.pilot_heartbeat(req, device={"device_id": "dev-2", "tenant_id": "global"})
    assert out["status"] == "ok"
    kwargs = record.await_args.kwargs
    assert kwargs["device_id"] == "dev-2"
    assert kwargs["tenant_id"] == "global"
    assert kwargs["seat_license_valid"] is True
    assert kwargs["last_ip"] == "192.168.122.21"
