"""Client gateway appliance IPv4 suggestion and auto-sync."""

from __future__ import annotations

import ipaddress
import json
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.models.network_host import (
    DataInterfaceDesiredConfig,
    HostInterfaceIpv4Config,
    InterfaceDesiredConfig,
    NetworkDesiredDocument,
    NetworkStatusResponse,
)
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

_APPLIED_DOC = NetworkDesiredDocument(
    management=InterfaceDesiredConfig(
        interface="enp1s0",
        ipv4=HostInterfaceIpv4Config(
            address=ipaddress.IPv4Address("192.168.122.50"),
            prefix_length=24,
            gateway=ipaddress.IPv4Address("192.168.122.1"),
        ),
    ),
    data=DataInterfaceDesiredConfig(
        interface="enp2s0",
        enabled=True,
        ipv4=HostInterfaceIpv4Config(
            address=ipaddress.IPv4Address("192.168.123.50"),
            prefix_length=24,
        ),
    ),
)


def test_client_gateway_includes_suggested_ipv4(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """GET client-gateway returns data-plane IPv4 suggestion when appliance is configured."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    # The host-agent path: no SWG_DATA_IP (it would win, W2-I / F-087), whatever the shell exports.
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "")

    async def _status() -> NetworkStatusResponse:
        return NetworkStatusResponse(state="CONFIGURED", setup_required=False, agent_reachable=True)

    async def _applied() -> NetworkDesiredDocument:
        return _APPLIED_DOC

    monkeypatch.setattr("sidecar.app.admin_network_host.fetch_network_status", _status)
    monkeypatch.setattr("sidecar.app.admin_network_host.fetch_network_applied", _applied)

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/client-gateway", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert r.json()["suggested_gateway_host"] == "192.168.123.50"


def test_network_confirm_auto_syncs_placeholder_gateway(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Network confirm persists client gateway IPv4 when profile is still 127.0.0.1."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    # The host-agent path: no SWG_DATA_IP (it would win, W2-I / F-087), whatever the shell exports.
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "")
    rds.kv["swg:client_gateway_profile"] = json.dumps(
        {
            "gateway_host": "127.0.0.1",
            "http_port": 80,
            "https_port": 443,
            "bypass_list": ["localhost"],
        }
    )

    async def _status() -> NetworkStatusResponse:
        return NetworkStatusResponse(state="CONFIGURED", setup_required=False, agent_reachable=True)

    async def _applied() -> NetworkDesiredDocument:
        return _APPLIED_DOC

    monkeypatch.setattr("sidecar.app.admin_network_host.confirm_network", AsyncMock(return_value={"status": "committed"}))
    monkeypatch.setattr("sidecar.app.admin_network_host.fetch_network_status", _status)
    monkeypatch.setattr("sidecar.app.admin_network_host.fetch_network_applied", _applied)

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.post("/admin/network/confirm", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    stored = json.loads(rds.kv["swg:client_gateway_profile"])
    assert stored["gateway_host"] == "192.168.123.50"
