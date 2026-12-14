"""W2-PF6 / finding 19 (QA proof attempt 3, row I2): the client gateway is never the management address.

Staff PCs use the client gateway as their proxy, which is the data role. On the proof box
``PUT /admin/network/client-gateway`` saved the management address. Management and data are separate
roles (SWG_MGMT_IP / SWG_DATA_IP): the API refuses the management address in every spelling with a
422 that says why, and the suggested host never falls back to it. Addresses below are RFC 5737
documentation addresses; no lab address.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_network_host as anh
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.models.network_host import HostInterfaceStatusResponse, HostInterfaceIpv4Config, NetworkStatusResponse
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

MGMT_IP = "198.51.100.10"
DATA_IP = "198.51.100.11"
_MGMT = ipaddress.IPv4Address(MGMT_IP)
KEY = "swg:client_gateway_profile"


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch, tmp_path):
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", MGMT_IP)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA_IP)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        yield client, tok, rds


def _put(client: TestClient, tok: str, host: str):
    return client.put(
        "/admin/network/client-gateway",
        json={"gateway_host": host, "http_port": 80, "https_port": 443, "bypass_list": ["*.local"]},
        headers={"Authorization": f"Bearer {tok}"},
    )


@pytest.mark.parametrize(
    "host",
    [
        MGMT_IP,
        f"{MGMT_IP}.",  # absolute form
        f" {MGMT_IP} ",
        f"::ffff:{MGMT_IP}",  # IPv4-mapped IPv6
        f"::ffff:{int(_MGMT) >> 16:x}:{int(_MGMT) & 0xFFFF:x}",  # the same, hex groups
        str(int(_MGMT)),  # one number
        hex(int(_MGMT)),
        ".".join(f"0{o:o}" for o in _MGMT.packed),  # octal labels
        ".".join(f"{o:03d}" for o in _MGMT.packed),  # zero-padded
    ],
)
def test_the_management_address_is_refused_in_every_spelling(box, host: str) -> None:
    client, tok, rds = box
    r = _put(client, tok, host)
    assert r.status_code == 422, (host, r.status_code, r.text[:200])
    assert KEY not in rds.kv


def test_the_refusal_says_why(box) -> None:
    client, tok, _ = box
    r = _put(client, tok, MGMT_IP)
    assert r.status_code == 422
    assert "management address" in r.text


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "0.0.0.0"])
def test_loopback_is_still_refused(box, host: str) -> None:
    client, tok, rds = box
    assert _put(client, tok, host).status_code == 422
    assert KEY not in rds.kv


@pytest.mark.parametrize("host", [DATA_IP, "203.0.113.7", "swg-gw.corp.example"])
def test_the_data_address_and_other_hosts_are_accepted(box, host: str) -> None:
    client, tok, rds = box
    r = _put(client, tok, host)
    assert r.status_code == 200, r.text[:200]
    assert json.loads(rds.kv[KEY])["gateway_host"] == host


def test_no_management_address_known_refuses_nothing_more(box, monkeypatch) -> None:
    client, tok, rds = box
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", "")
    assert _put(client, tok, MGMT_IP).status_code == 200


def test_the_suggestion_never_falls_back_to_the_management_address(monkeypatch) -> None:
    """No SWG_DATA_IP: the host agent's interface is the management one; suggest nothing rather than it."""
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", MGMT_IP)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "")

    async def _status() -> NetworkStatusResponse:
        return NetworkStatusResponse(state="CONFIGURED", setup_required=False, agent_reachable=True)

    async def _applied():
        return None

    async def _iface() -> HostInterfaceStatusResponse:
        return HostInterfaceStatusResponse(
            interface="eth0", ipv4=HostInterfaceIpv4Config(address=_MGMT, prefix_length=24)
        )

    monkeypatch.setattr(anh, "fetch_network_status", _status)
    monkeypatch.setattr(anh, "fetch_network_applied", _applied)
    monkeypatch.setattr(anh, "fetch_host_interface", _iface)
    assert asyncio.run(anh._resolve_appliance_gateway_ipv4()) is None
