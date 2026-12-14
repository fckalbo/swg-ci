"""B-007: pilot enroll uses trusted client_ip_for_rate_limit."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import Request

from sidecar.app import config as config_mod
from sidecar.app.pilot import routes as pilot_routes


@pytest.mark.asyncio
async def test_pilot_enroll_uses_client_ip_for_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, str] = {}

    async def _fake_limit(ip: str) -> None:
        captured["ip"] = ip

    monkeypatch.setattr(pilot_routes.store, "enforce_enroll_rate_limit", _fake_limit)
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    monkeypatch.setattr(pilot_routes.store, "assert_enrollment_code_usable", AsyncMock())
    monkeypatch.setattr(
        pilot_routes.store,
        "enroll_device",
        AsyncMock(return_value={"device_id": "dev-1", "token_gen": 0}),
    )
    async def _fake_guarded(_request, **kwargs):
        return await kwargs["perform"]()

    monkeypatch.setattr(pilot_routes, "guarded_admin_change", _fake_guarded)
    monkeypatch.setattr(pilot_routes, "issue_pilot_device_token", lambda **_: "tok")
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "10.0.0.5")

    scope = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"1.2.3.4, 198.51.100.20")],
        "client": ("10.0.0.5", 12345),
    }
    request = Request(scope)

    resp = await pilot_routes.pilot_enroll(
        request,
        pilot_routes.EnrollBody(code="validcode12", hostname="host", os="linux"),
    )
    assert resp["device_id"] == "dev-1"
    assert captured["ip"] == "198.51.100.20"
