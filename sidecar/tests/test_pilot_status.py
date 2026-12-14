"""Tests for GET /pilot/status (tray agent)."""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.licensing.schema import LicenseContext, LicensePayload, LicenseStatus
from sidecar.app.pilot import routes as pilot_routes


def _device() -> dict[str, Any]:
    return {"device_id": "dev-tray-1", "tenant_id": "global"}


def _active_ctx() -> LicenseContext:
    now = int(time.time())
    payload = LicensePayload(
        lic_id="lic-tray",
        deployment_id="dep",
        tenant_id="global",
        issued_at=now - 3600,
        expires_at=now + 86400,
        enabled_features=["email_filtering", "category_blocking"],
        jti="tray-jti",
    )
    return LicenseContext(status=LicenseStatus.ACTIVE, payload=payload, verified_at=now, message="ok")


@pytest.fixture
def pilot_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    async def _device_dep() -> dict[str, Any]:
        return _device()

    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", True)
    app_main.app.dependency_overrides[pilot_routes.get_pilot_device] = _device_dep
    monkeypatch.setattr(
        "sidecar.app.licensing.store.resolve_license_context",
        AsyncMock(return_value=_active_ctx()),
    )
    monkeypatch.setattr(
        pilot_routes.store,
        "get_endpoint",
        AsyncMock(
            return_value={
                "device_id": "dev-tray-1",
                "status": "active",
                "seat_license_valid": True,
            }
        ),
    )
    client = TestClient(app_main.app)
    yield client
    app_main.app.dependency_overrides.pop(pilot_routes.get_pilot_device, None)


def test_pilot_status_returns_license_and_features(pilot_client: TestClient) -> None:
    r = pilot_client.get("/pilot/status")
    assert r.status_code == 200
    body = r.json()
    assert body["device_id"] == "dev-tray-1"
    assert body["license_status"] == "ACTIVE"
    assert body["license_valid"] is True
    assert body["web_filtering"] is True
    assert body["email_filtering"] is True
    assert "email_filtering" in body["enabled_features"]
