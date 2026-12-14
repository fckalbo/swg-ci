"""Desired-state lab contract: proxy_mode=direct, dns.mode=none."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from sidecar.app.pilot import desired_state as ds


class _License:
    def has_feature(self, _feature) -> bool:
        return False


@pytest.mark.asyncio
async def test_build_desired_state_direct_dns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 4, "endpoint": {"enforce": True}}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(return_value={"browsers": []}),
    )
    monkeypatch.setattr(
        "sidecar.app.certificates.load_trust_material",
        lambda: {"ca_fingerprint": "aa", "ca_cert_pem": "PEM"},
    )
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    monkeypatch.setattr(ds.config, "PILOT_DEFAULT_GATEWAY_HOST", "192.168.122.79")
    monkeypatch.setattr(ds.config, "SWG_MGMT_IP", "192.168.122.78")
    monkeypatch.setattr(ds.config, "SWG_DATA_IP", "192.168.122.79")

    body = await ds.build_desired_state("global", "dev-1")
    assert body["network"]["proxy_mode"] == "direct"
    assert body["network"]["pac_url"] == ""
    assert body["network"]["gateway_host"] == "192.168.122.79"
    assert body["network"]["http_port"] == 80
    assert "192.168.122.78" in body["network"]["bypass"]
    assert "192.168.122.79" in body["network"]["bypass"]
    assert body["dns"]["mode"] == "none"
    assert body["dns"]["force_appliance_resolver"] is False
    assert body["control_plane_url"] == ""


@pytest.mark.asyncio
async def test_build_desired_state_none_without_gateway(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 1}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(return_value={"browsers": []}),
    )
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    monkeypatch.setattr(ds.config, "PILOT_DEFAULT_GATEWAY_HOST", "")

    body = await ds.build_desired_state("global", "dev-1")
    assert body["network"]["proxy_mode"] == "none"
    assert body["dns"]["mode"] == "none"


def test_firewall_lock_needs_dns(monkeypatch):
    """Lock on without approved DNS and without appliance DNS would cut PCs off their DNS."""
    from sidecar.app import config as cfg
    from sidecar.app.pilot.desired_state import firewall_policy

    monkeypatch.setattr(cfg, "PILOT_FIREWALL_LOCK", True)
    monkeypatch.setattr(cfg, "PILOT_FIREWALL_APPROVED_DNS", [])
    monkeypatch.setattr(cfg, "FF_DNS_BLOCKING_ENABLED", False)
    fw = firewall_policy("192.0.2.10")
    assert fw["enabled"] is False and fw["disabled_reason"] == "no_approved_dns"

    monkeypatch.setattr(cfg, "PILOT_FIREWALL_APPROVED_DNS", ["10.0.0.53"])
    assert firewall_policy("192.0.2.10") == {"enabled": True, "approved_dns": ["10.0.0.53"]}

    monkeypatch.setattr(cfg, "PILOT_FIREWALL_APPROVED_DNS", [])
    monkeypatch.setattr(cfg, "FF_DNS_BLOCKING_ENABLED", True)
    assert firewall_policy("192.0.2.10") == {"enabled": True, "approved_dns": ["192.0.2.10"]}

    monkeypatch.setattr(cfg, "PILOT_FIREWALL_LOCK", False)
    assert firewall_policy("192.0.2.10")["enabled"] is False
