"""W2-Q fix round 3: client-gateway host publication (nothing vs placeholder vs healthy)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from sidecar.app.pilot import desired_state as ds

DATA = "192.168.122.79"

# Stored placeholders / loopback / malformed numeric literals — never published as-is.
PLACEHOLDER_STORED = [
    "127.0.0.1",
    "127.1",
    "127.0.0.2",
    "0x7f.1",
    "0177.0.0.1",
    "127.000.000.001",
    "2130706433",
    "127.0.0.1.",
    "localhost",
    "::1",
    "0:0:0:0:0:0:0:1",
    "::ffff:127.0.0.1",
    "169.254.169.254",
    "0.0.0.0",
    "224.0.0.1",
]


def test_nothing_configured_stays_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing/empty stored host: no proxy change, even when SWG_DATA_IP is set."""
    monkeypatch.setattr(ds.config, "SWG_DATA_IP", DATA)
    assert ds.resolve_client_gateway_host("") == ""
    assert ds.resolve_client_gateway_host("   ") == ""


@pytest.mark.parametrize("stored", PLACEHOLDER_STORED)
def test_placeholder_stored_uses_data_ip_when_configured(stored: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds.config, "SWG_DATA_IP", DATA)
    assert ds.resolve_client_gateway_host(stored) == DATA


@pytest.mark.parametrize("stored", PLACEHOLDER_STORED)
def test_placeholder_stored_empty_when_no_data_ip(stored: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds.config, "SWG_DATA_IP", "")
    assert ds.resolve_client_gateway_host(stored) == ""


@pytest.mark.parametrize(
    "stored,expected",
    [
        ("10.0.1.50", "10.0.1.50"),
        ("192.168.122.79", "192.168.122.79"),
        ("gateway.lab.corp", "gateway.lab.corp"),
        ("gateway.lab.corp.", "gateway.lab.corp"),
        ("10.0.1.50.", "10.0.1.50"),
    ],
)
def test_healthy_stored_values_unchanged(stored: str, expected: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds.config, "SWG_DATA_IP", DATA)
    assert ds.resolve_client_gateway_host(stored) == expected


class _License:
    def has_feature(self, _feature) -> bool:
        return False


@pytest.mark.asyncio
async def test_build_none_when_no_gateway_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    """Baseline: empty default + empty SWG_DATA_IP -> proxy_mode none (test_desired_state_direct)."""
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 1}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(return_value={"browsers": []}),
    )
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    monkeypatch.setattr(ds.config, "PILOT_DEFAULT_GATEWAY_HOST", "")
    monkeypatch.setattr(ds.config, "SWG_DATA_IP", DATA)

    body = await ds.build_desired_state("global", "dev-1")
    assert body["network"]["proxy_mode"] == "none"
    assert body["network"]["gateway_host"] == ""


@pytest.mark.asyncio
async def test_build_direct_when_stored_loopback_and_data_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 1}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(return_value={"browsers": []}),
    )
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    monkeypatch.setattr(ds.config, "PILOT_DEFAULT_GATEWAY_HOST", "127.0.0.1")
    monkeypatch.setattr(ds.config, "SWG_DATA_IP", DATA)
    monkeypatch.setattr("sidecar.app.certificates.load_trust_material", lambda: {"ca_fingerprint": "", "ca_cert_pem": ""})
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", AsyncMock(side_effect=RuntimeError("off")))

    body = await ds.build_desired_state("global", "dev-1")
    assert body["network"]["proxy_mode"] == "direct"
    assert body["network"]["gateway_host"] == DATA
    assert body["network"]["http_port"] == 80


@pytest.mark.asyncio
async def test_build_none_when_stored_loopback_and_no_data_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 1}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(return_value={"browsers": []}),
    )
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    monkeypatch.setattr(ds.config, "PILOT_DEFAULT_GATEWAY_HOST", "127.0.0.1")
    monkeypatch.setattr(ds.config, "SWG_DATA_IP", "")

    body = await ds.build_desired_state("global", "dev-1")
    assert body["network"]["proxy_mode"] == "none"
    assert body["network"]["gateway_host"] == ""