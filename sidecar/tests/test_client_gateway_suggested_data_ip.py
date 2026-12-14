"""W2-I / F-087: the suggested client gateway (and enrolment) host is the data address.

On the Lite proof VM the host agent is absent, so ``suggested_gateway_host`` came back empty and
the Admin UI fell back to ``127.0.0.1`` (persona Karim: "enrol against http://127.0.0.1:8010",
Client gateway pre-filled with 127.0.0.1). ``SWG_DATA_IP`` (the address the data-plane
listeners bind to) was never used. The suggestion must prefer ``config.SWG_DATA_IP`` in appliance
mode, and must never be loopback or the request's Host.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_network_host as anh
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.models.network_host import (
    HostInterfaceIpv4Config,
    HostInterfaceStatusResponse,
    InterfaceDesiredConfig,
    NetworkDesiredDocument,
    NetworkStatusResponse,
)
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

DATA_IP = "10.213.3.15"
MGMT_IP = "10.213.2.15"


def _agent_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    """The Lite image: no host agent socket (fetch_network_status says unreachable)."""

    async def _status() -> NetworkStatusResponse:
        return NetworkStatusResponse(state="CONFIGURED", setup_required=False, agent_reachable=False)

    monkeypatch.setattr(anh, "fetch_network_status", _status)


def _agent_with(monkeypatch: pytest.MonkeyPatch, *, applied: NetworkDesiredDocument | None, iface_ip: str | None) -> None:
    async def _status() -> NetworkStatusResponse:
        return NetworkStatusResponse(state="CONFIGURED", setup_required=False, agent_reachable=True)

    async def _applied() -> NetworkDesiredDocument | None:
        return applied

    async def _iface() -> HostInterfaceStatusResponse:
        ipv4 = None
        if iface_ip:
            ipv4 = HostInterfaceIpv4Config(address=ipaddress.IPv4Address(iface_ip), prefix_length=8)
        return HostInterfaceStatusResponse(interface="eth0", ipv4=ipv4)

    monkeypatch.setattr(anh, "fetch_network_status", _status)
    monkeypatch.setattr(anh, "fetch_network_applied", _applied)
    monkeypatch.setattr(anh, "fetch_host_interface", _iface)


def _mgmt_only_doc(ip: str) -> NetworkDesiredDocument:
    """Linked appliance: data role not split out, management static on the one NIC."""
    return NetworkDesiredDocument(
        management=InterfaceDesiredConfig(
            interface="enp1s0",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address(ip),
                prefix_length=24,
                gateway=ipaddress.IPv4Address("10.213.2.1"),
            ),
        ),
    )


def _suggest() -> str | None:
    return asyncio.run(anh._resolve_appliance_gateway_ipv4())


@pytest.fixture
def appliance(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA_IP)
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", MGMT_IP)
    return monkeypatch


def test_suggested_is_swg_data_ip_without_host_agent(appliance: pytest.MonkeyPatch) -> None:
    _agent_absent(appliance)
    assert _suggest() == DATA_IP


def test_suggested_prefers_swg_data_ip_over_host_agent_management(appliance: pytest.MonkeyPatch) -> None:
    _agent_with(appliance, applied=_mgmt_only_doc(MGMT_IP), iface_ip=MGMT_IP)
    assert _suggest() == DATA_IP


@pytest.mark.parametrize("bad", ["127.0.0.1", "127.9.9.9", "0.0.0.0", "::1", "localhost", "not-an-ip", ""])
def test_suggested_never_loopback_or_junk_from_config(appliance: pytest.MonkeyPatch, bad: str) -> None:
    appliance.setattr(config_mod, "SWG_DATA_IP", bad)
    _agent_absent(appliance)
    assert _suggest() is None


def test_suggested_never_loopback_from_the_host_interface(appliance: pytest.MonkeyPatch) -> None:
    appliance.setattr(config_mod, "SWG_DATA_IP", "")
    _agent_with(appliance, applied=None, iface_ip="127.0.0.1")
    assert _suggest() is None


def test_suggested_falls_back_to_host_agent_without_data_ip(appliance: pytest.MonkeyPatch) -> None:
    appliance.setattr(config_mod, "SWG_DATA_IP", "")
    _agent_with(appliance, applied=None, iface_ip="10.213.4.20")
    assert _suggest() == "10.213.4.20"


def test_suggested_unchanged_outside_appliance_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", False)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA_IP)
    assert _suggest() is None


def _route_client(monkeypatch: pytest.MonkeyPatch, tmp_path, rds: PolicyRedis) -> tuple[TestClient, str]:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    return TestClient(app_main.app), tok


def test_route_suggests_data_ip_and_ignores_request_host(appliance: pytest.MonkeyPatch, tmp_path) -> None:
    _agent_absent(appliance)
    client, tok = _route_client(appliance, tmp_path, PolicyRedis())
    headers = {
        "Authorization": f"Bearer {tok}",
        "Host": "console.evil.example:8080",
        "X-Forwarded-Host": "console.evil.example",
    }
    with client:
        r = client.get("/admin/network/client-gateway", headers=headers)
    assert r.status_code == 200
    body = r.json()
    assert body["suggested_gateway_host"] == DATA_IP
    assert "evil" not in json.dumps(body)


def test_confirm_auto_sync_writes_the_data_ip_into_a_placeholder_profile(
    appliance: pytest.MonkeyPatch, tmp_path
) -> None:
    rds = PolicyRedis()
    rds.kv["swg:client_gateway_profile"] = json.dumps(
        {"gateway_host": "127.0.0.1", "http_port": 80, "https_port": 443, "bypass_list": ["localhost"]}
    )
    _agent_with(appliance, applied=_mgmt_only_doc(MGMT_IP), iface_ip=MGMT_IP)
    appliance.setattr(anh, "confirm_network", AsyncMock(return_value={"status": "committed"}))
    client, tok = _route_client(appliance, tmp_path, rds)
    with client:
        r = client.post("/admin/network/confirm", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert json.loads(rds.kv["swg:client_gateway_profile"])["gateway_host"] == DATA_IP
