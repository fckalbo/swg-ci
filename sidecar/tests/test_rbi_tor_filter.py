"""W4-A08: Tor browser names must be rejected / filtered from RBI."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from sidecar.app import admin_rbi
from sidecar.app import rbi_service
from sidecar.app.rbi import engine as rbi_engine


def test_is_tor_workspace_name_matches_variants() -> None:
    assert rbi_service.is_tor_workspace_name("tor-browser")
    assert rbi_service.is_tor_workspace_name("Tor Browser")
    assert rbi_service.is_tor_workspace_name("tor")
    assert not rbi_service.is_tor_workspace_name("firefox")
    assert not rbi_service.is_tor_workspace_name("Monitor")  # contains "tor" substring
    assert not rbi_service.is_tor_workspace_name("editor")


@pytest.mark.asyncio
async def test_resolve_image_rejects_tor_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _boom(*_a, **_k):
        raise AssertionError("list_rbi_images should not be called for tor browser request")

    monkeypatch.setattr(rbi_service, "list_rbi_images", _boom)
    with pytest.raises(HTTPException) as ei:
        await rbi_service.resolve_image(None, "tor-browser")
    assert ei.value.status_code == 422
    assert "Tor" in ei.value.detail


@pytest.mark.asyncio
async def test_resolve_image_rejects_tor_image_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        rbi_service,
        "list_rbi_images",
        AsyncMock(
            return_value=[
                {"image_id": "ff-1", "friendly_name": "Firefox", "enabled": True},
                {"image_id": "tor-1", "friendly_name": "Tor Browser", "enabled": True},
            ]
        ),
    )
    with pytest.raises(HTTPException) as ei:
        await rbi_service.resolve_image("tor-1", None)
    assert ei.value.status_code == 422
    assert "Tor" in ei.value.detail


@pytest.mark.asyncio
async def test_rbi_status_filters_tor_from_images(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(admin_rbi, "require_rbi_collection", lambda: None)
    monkeypatch.setattr(admin_rbi, "count_active_sessions", AsyncMock(return_value=0))
    monkeypatch.setattr(
        rbi_engine,
        "overview",
        AsyncMock(
            return_value={
                "available": True,
                "max_sessions": 2,
                "active": 0,
                "remaining": 2,
            }
        ),
    )
    monkeypatch.setattr(
        admin_rbi,
        "list_rbi_images",
        AsyncMock(
            return_value=[
                {"image_id": "ff-1", "friendly_name": "Firefox", "enabled": True},
                {"image_id": "tor-1", "friendly_name": "tor-browser", "enabled": True},
                {"image_id": "ch-1", "friendly_name": "Chrome", "enabled": True},
            ]
        ),
    )
    from sidecar.app import config

    monkeypatch.setattr(config, "RBI_GATEWAY_POLICY_PROVEN", True)
    principal = type("P", (), {"roles": ["admin"], "tenant_id": "global"})()
    out = await admin_rbi.rbi_status(principal)  # type: ignore[arg-type]
    assert out.get("filtered") is True
    names = {str(i.get("friendly_name") or "").lower() for i in out["images"]}
    assert "firefox" in names
    assert "chrome" in names
    assert any("tor" in n for n in names)
