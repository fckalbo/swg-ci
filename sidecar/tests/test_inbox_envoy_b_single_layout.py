"""W3-C2 F-171: single layouts must not probe envoy-b or raise dataplane.envoy_not_ready for it."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import classifier_io
from sidecar.app.notifications import query as query_mod

ROOT = Path(__file__).resolve().parents[2]


def _patch_collect(monkeypatch: pytest.MonkeyPatch, *, envoy_ok: dict[str, bool]) -> list[str]:
    """Patch probes; record which Envoy admin URLs were hit."""
    hit: list[str] = []

    async def _http_ok(_client, url: str) -> bool:
        hit.append(str(url))
        if "envoy-b" in str(url):
            return bool(envoy_ok.get("b", True))
        if "envoy-a" in str(url):
            return bool(envoy_ok.get("a", True))
        return True

    async def _gauge(_client, query: str):
        return None

    monkeypatch.setattr(query_mod, "_prom_gauge", _gauge)
    monkeypatch.setattr(query_mod, "_am_firing", AsyncMock(return_value=(True, [])))
    monkeypatch.setattr(query_mod, "_http_ok", _http_ok)
    monkeypatch.setattr(query_mod, "_read_banner", AsyncMock(return_value=None))
    monkeypatch.setattr(query_mod, "_read_ldap_last_test", AsyncMock(return_value=None))
    from sidecar.app import certificates as certificates_mod

    monkeypatch.setattr(certificates_mod, "_ca_path", lambda: ROOT / "does-not-exist" / "ca.crt")
    monkeypatch.setattr(classifier_io, "is_rbi_available", AsyncMock(return_value=True))
    return hit


@pytest.mark.asyncio
async def test_lite_does_not_probe_envoy_b_or_fire(monkeypatch: pytest.MonkeyPatch) -> None:
    """Quiet: lite layout, envoy-a up → no envoy_not_ready even if envoy-b would be down."""
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    hit = _patch_collect(monkeypatch, envoy_ok={"a": True, "b": False})
    body = await query_mod.collect_notifications()
    ids = {i["event_id"] for i in body["items"]}
    assert "dataplane.envoy_not_ready" not in ids
    assert not any("envoy-b" in u for u in hit), hit


@pytest.mark.asyncio
async def test_lite_fires_when_envoy_a_down(monkeypatch: pytest.MonkeyPatch) -> None:
    """Firing: lite layout, envoy-a down → dataplane.envoy_not_ready."""
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    hit = _patch_collect(monkeypatch, envoy_ok={"a": False, "b": False})
    body = await query_mod.collect_notifications()
    ids = {i["event_id"]: i for i in body["items"]}
    assert "dataplane.envoy_not_ready" in ids
    assert not any("envoy-b" in u for u in hit), hit
    assert ids["dataplane.envoy_not_ready"]["fields"].get("envoy_a_ready") is False


@pytest.mark.asyncio
async def test_ha_still_probes_envoy_b(monkeypatch: pytest.MonkeyPatch) -> None:
    """HA keeps both: envoy-b down still fires."""
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    hit = _patch_collect(monkeypatch, envoy_ok={"a": True, "b": False})
    body = await query_mod.collect_notifications()
    ids = {i["event_id"] for i in body["items"]}
    assert "dataplane.envoy_not_ready" in ids
    assert any("envoy-b" in u for u in hit), hit
