"""W3-C2: GET /admin/about is the one source for version, edition, seats and modules."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from sidecar.app.auth import Identity
from sidecar.app.licensing import routes as routes_mod
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="auditor", claims={}, roles=["auditor"])


@pytest.mark.asyncio
async def test_about_reports_version_edition_and_seats(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AMASTAN_PRODUCT_IMAGE_TAG", "1.1.0-rc.3")
    monkeypatch.setenv("SWG_PACK", "lite")
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_APPLIANCE_NAME", "lab-box-01")

    ctx = LicenseContext(status=LicenseStatus.MISSING, message="No active license in Redis")
    monkeypatch.setattr(routes_mod, "resolve_license_context", AsyncMock(return_value=ctx))
    monkeypatch.setattr(
        routes_mod,
        "_build_utilization",
        AsyncMock(
            return_value={
                "named_seats": {"active": 2, "max": 25},
                "users": {"active": 1, "max": 25},
                "endpoints": {"active": 1, "max": 25},
                "proxy_sources": {"active": 3, "max": 25, "warnings": []},
            }
        ),
    )

    async def _snap():
        return {
            "layout": "lite",
            "modules": {
                "core": {"state": "on"},
                "obs_full": {"state": "off"},
                "ai_guard": {"state": "off"},
                "rbi": {"state": "on"},
            },
        }

    monkeypatch.setattr(
        "sidecar.app.modules.effective_modules_snapshot",
        _snap,
        raising=False,
    )
    import sidecar.app.modules as modules_mod

    monkeypatch.setattr(modules_mod, "effective_modules_snapshot", _snap)

    body = await routes_mod.about_box(_user())
    assert body["version"] == "1.1.0-rc.3"
    assert body["appliance_name"] == "lab-box-01"
    assert body["edition"] == "lite"
    assert body["pack"] in ("lite", "community-lite", "community_lite")
    assert "other" not in str(body["edition"]).lower()
    assert body["seats"]["named"]["active"] == 2
    assert body["seats"]["proxy_sources_30d"]["active"] == 3
    assert "obs_full" not in body["modules_on"]
    assert body["licence"]["plain"]  # plain-words state, never "Redis"
    assert "redis" not in body["licence"]["plain"].lower()


@pytest.mark.asyncio
async def test_about_paid_pack_never_named_other(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.licensing.schema import LicensePayload

    monkeypatch.setenv("AMASTAN_PRODUCT_IMAGE_TAG", "1.1.0")
    monkeypatch.setenv("SWG_PACK", "")
    monkeypatch.setenv("SWG_LAYOUT", "standard")
    payload = LicensePayload(
        lic_id="lic-1",
        pack_type="business",
        max_users=100,
        max_endpoints=100,
        max_tenants=1,
        enabled_features=[],
        tenant_id="global",
        issued_at=1,
        expires_at=9999999999,
        customer_name="Acme",
        deployment_id="dep-1",
    )
    ctx = LicenseContext(status=LicenseStatus.ACTIVE, message="ok", payload=payload)
    monkeypatch.setattr(routes_mod, "resolve_license_context", AsyncMock(return_value=ctx))
    monkeypatch.setattr(
        routes_mod,
        "_build_utilization",
        AsyncMock(
            return_value={
                "named_seats": {"active": 1, "max": 100},
                "users": {"active": 1, "max": 100},
                "endpoints": {"active": 0, "max": 100},
                "proxy_sources": {"active": 1, "max": 100, "warnings": []},
            }
        ),
    )

    async def _snap():
        return {"layout": "standard", "modules": {"core": {"state": "on"}}}

    import sidecar.app.modules as modules_mod

    monkeypatch.setattr(modules_mod, "effective_modules_snapshot", _snap)

    body = await routes_mod.about_box(_user())
    assert body["edition"] != "other"
    assert "business" in body["pack"].lower() or "business" in body["edition"].lower()
