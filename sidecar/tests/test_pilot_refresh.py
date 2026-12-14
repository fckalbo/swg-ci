"""POST /pilot/refresh — 30d JWT + generation bump."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app.main import app
from sidecar.app.pilot import routes as pilot_routes


def _device() -> dict[str, Any]:
    return {"device_id": "dev-refresh-1", "tenant_id": "global"}


@pytest.fixture
def refresh_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    async def _device_dep() -> dict[str, Any]:
        return _device()

    app.dependency_overrides[pilot_routes.get_pilot_device] = _device_dep
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    monkeypatch.setattr(pilot_routes, "issue_pilot_device_token", lambda **kwargs: f"new-token-gen-{kwargs.get('gen', 0)}")
    monkeypatch.setattr(
        pilot_routes.store,
        "get_endpoint",
        AsyncMock(return_value={"device_id": "dev-refresh-1", "status": "active", "token_gen": 0}),
    )
    monkeypatch.setattr(pilot_routes.store, "rotate_token_gen", AsyncMock(return_value=1))
    client = TestClient(app)
    yield client
    app.dependency_overrides.pop(pilot_routes.get_pilot_device, None)


def test_pilot_refresh_issues_new_token(refresh_client: TestClient) -> None:
    r = refresh_client.post("/pilot/refresh")
    assert r.status_code == 200
    body = r.json()
    assert body["device_id"] == "dev-refresh-1"
    assert body["device_token"] == "new-token-gen-1"
    assert body["tenant_id"] == "global"


def test_pilot_refresh_404_when_revoked(refresh_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        pilot_routes.store,
        "get_endpoint",
        AsyncMock(return_value={"device_id": "dev-refresh-1", "status": "revoked"}),
    )
    r = refresh_client.post("/pilot/refresh")
    assert r.status_code == 404
