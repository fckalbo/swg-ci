"""Trap-page warn (road_27 lite) — honesty + warn-only contract."""

from __future__ import annotations

import pytest

from sidecar.app.phish import service as phish_service
from sidecar.app.phish.service import PHISH_HONESTY, build_warn_html, get_status


def test_honesty_forbids_fully_secure_and_safe_browsing_claims() -> None:
    """Verify honesty forbids fully secure and safe browsing claims."""
    hon = PHISH_HONESTY
    assert "Warn-only" in hon or "warn-only" in hon.lower()
    assert "not block-by-default" in hon.lower() or "Not block-by-default" in hon
    assert "Safe Browsing" in hon
    assert "Fully secure" in hon
    low = hon.lower()
    assert "does not claim fully secure" in low
    assert "not google safe browsing" in low


@pytest.mark.asyncio
async def test_status_warn_ready_when_ff_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify status warn ready when ff on."""
    monkeypatch.setattr(phish_service.config, "FF_PHISH_WARN_ENABLED", True)
    monkeypatch.setattr(phish_service.config, "PHISH_WARN_DEMO_HOSTS", "trap.example")
    monkeypatch.setattr(phish_service.database, "redis_client", None)
    st = await get_status()
    assert st["configured"] is True
    assert st["status"] == "warn_ready"
    assert st["mode"] == "warn_only"
    assert st["claims"]["block_by_default"] is False
    assert st["claims"]["fully_secure"] is False
    assert st["claims"]["safe_browsing"] is False
    assert "trap.example" in st["demo_hosts"]
    assert isinstance(st.get("patterns"), list) and st["patterns"]


@pytest.mark.asyncio
async def test_status_disabled_when_ff_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify status disabled when ff off."""
    monkeypatch.setattr(phish_service.config, "FF_PHISH_WARN_ENABLED", False)
    monkeypatch.setattr(phish_service.database, "redis_client", None)
    st = await get_status()
    assert st["configured"] is False
    assert st["status"] == "disabled"


@pytest.mark.asyncio
async def test_check_demo_host_warns_never_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify check demo host warns never blocks."""
    monkeypatch.setattr(phish_service.config, "FF_PHISH_WARN_ENABLED", True)
    monkeypatch.setattr(phish_service.config, "PHISH_WARN_DEMO_HOSTS", "trap.example")
    monkeypatch.setattr(phish_service.database, "redis_client", None)
    out = await phish_service.check_url("https://trap.example/login", include_html=True)
    assert out["verdict"] == "warn"
    assert out["mode"] == "warn_only"
    assert out["verdict"] != "block"
    assert "warn_html" in out
    assert "Warning" in out["warn_html"]
    assert "Fully secure" in out["honesty"]
    assert out["claims"]["block_by_default"] is False


@pytest.mark.asyncio
async def test_check_unknown_is_miss(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify check unknown is miss."""
    monkeypatch.setattr(phish_service.config, "FF_PHISH_WARN_ENABLED", True)
    monkeypatch.setattr(phish_service.config, "PHISH_WARN_DEMO_HOSTS", "trap.example")
    monkeypatch.setattr(phish_service.database, "redis_client", None)
    out = await phish_service.check_url("https://example.com/", include_html=True)
    assert out["verdict"] == "miss"
    assert "warn_html" not in out


def test_warn_html_is_interstitial_not_block() -> None:
    """Verify warn html is interstitial not block."""
    page = build_warn_html("https://trap.example/x", ["demo_host:trap.example"])
    assert "Continue anyway" in page
    assert "Go back" in page
    assert "not blocked" in page.lower() or "warning" in page.lower()
    assert "Fully secure" in page  # honesty footer mentions the forbidden claim as negation
