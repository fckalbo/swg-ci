"""Admin appliance network host façade and client gateway profile routes."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.models.network_host import (
    ClientGatewayPutRequest,
    HostInterfaceIpv4Config,
    HostInterfacePutRequest,
    HostInterfaceStatusResponse,
)
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def test_capabilities_superadmin(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """GET /admin/network/capabilities returns appliance flags for superadmin."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", False)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/capabilities", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    body = r.json()
    assert body["host_network_manageable"] is False
    assert body["appliance_mode"] is False


def test_capabilities_admin_allowed(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """F-077: admin (without superadmin) may read network capabilities; mutations stay superadmin-only."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    headers = {"Authorization": f"Bearer {tok}"}
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/capabilities", headers=headers)
        assert r.status_code == 200
        body = r.json()
        assert "host_network_manageable" in body
        assert "appliance_mode" in body
        # Founder condition on F-077: every network-change mutation stays superadmin-only.
        mutations = [
            ("PUT", "/admin/network/desired", {
                "management": {"interface": "ens3", "ipv4": "192.0.2.10/24", "gateway": "192.0.2.1", "dns": ["1.1.1.1"]},
                "data": {"enabled": True, "interface": "ens4", "ipv4": "198.51.100.10/24"},
                "plane_isolation": True,
            }),
            ("POST", "/admin/network/apply", None),
            ("POST", "/admin/network/confirm", None),
            ("POST", "/admin/network/rollback", None),
            ("PUT", "/admin/network/client-gateway", {
                "gateway_host": "198.51.100.10",
                "http_port": 80,
                "https_port": 443,
                "bypass_list": [],
            }),
        ]
        for method, path, payload in mutations:
            if method == "PUT":
                resp = client.put(path, json=payload, headers=headers)
            else:
                resp = client.post(path, headers=headers)
            assert resp.status_code == 403, f"admin must get 403 on {method} {path}, got {resp.status_code}"


def test_admin_classify_test_canary(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """GET /admin/classify/test-canary works with admin-api JWT (onboarding wizard)."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/classify/test-canary", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "allow"
    assert body["reason"] == "internal_canary"


def test_client_gateway_put_and_get(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """PUT /admin/network/client-gateway persists profile in Redis."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    payload = {
        "gateway_host": "10.0.1.50",
        "http_port": 8080,
        "https_port": 8443,
        "bypass_list": ["localhost", "*.corp.local"],
    }
    with TestClient(app_main.app) as client:
        put = client.put(
            "/admin/network/client-gateway",
            json=payload,
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert put.status_code == 200
        got = client.get("/admin/network/client-gateway", headers={"Authorization": f"Bearer {tok}"})
    assert got.status_code == 200
    body = got.json()
    assert body["gateway_host"] == "10.0.1.50"
    assert body["http_port"] == 8080
    stored = json.loads(rds.kv["swg:client_gateway_profile"])
    assert stored["gateway_host"] == "10.0.1.50"


def test_client_gateway_rejects_admin_control_plane(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """PUT must refuse management-plane control_plane_url so it never hits Redis."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/client-gateway",
            json={
                "gateway_host": "192.168.122.79",
                "http_port": 80,
                "https_port": 443,
                "bypass_list": [],
                "control_plane_url": "http://192.168.122.78:8080",
            },
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422
    assert "swg:client_gateway_profile" not in rds.kv


def test_client_gateway_persists_control_plane_url(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        put = client.put(
            "/admin/network/client-gateway",
            json={
                "gateway_host": "192.168.122.79",
                "http_port": 80,
                "https_port": 443,
                "bypass_list": [],
                "control_plane_url": "http://192.168.122.79:8010",
            },
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert put.status_code == 200
        got = client.get("/admin/network/client-gateway", headers={"Authorization": f"Bearer {tok}"})
    assert got.status_code == 200
    assert got.json()["control_plane_url"] == "http://192.168.122.79:8010"
    stored = json.loads(rds.kv["swg:client_gateway_profile"])
    assert stored["control_plane_url"] == "http://192.168.122.79:8010"


def test_client_gateway_rejects_shell_chars(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Client gateway host must reject shell metacharacters."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/client-gateway",
            json={
                "gateway_host": "10.0.0.1; rm -rf /",
                "http_port": 80,
                "https_port": 443,
                "bypass_list": [],
            },
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422


def test_interface_get_requires_appliance_mode(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Host interface route returns 404 when appliance mode is disabled."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", False)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/interface", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 404


def test_interface_get_from_host_agent(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """GET /admin/network/interface proxies to host agent client."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    mock_status = HostInterfaceStatusResponse(
        interface="eth0",
        dhcp4=False,
        ipv4=HostInterfaceIpv4Config(
            address="10.0.1.50",
            prefix_length=24,
            gateway="10.0.1.1",
        ),
        agent_reachable=True,
    )
    with patch(
        "sidecar.app.admin_network_host.fetch_host_interface",
        new=AsyncMock(return_value=mock_status),
    ):
        tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
        with TestClient(app_main.app) as client:
            r = client.get("/admin/network/interface", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    body = r.json()
    assert body["interface"] == "eth0"
    assert body["ipv4"]["address"] == "10.0.1.50"
    assert body["ipv4"]["prefix_length"] == 24


def test_host_interface_accepts_bond_and_vlan_names() -> None:
    """Enterprise interface names (bond0, eth0.200, ens3:1) pass Pydantic validation."""
    for name in ("bond0", "eth0.200", "ens3:1"):
        req = HostInterfacePutRequest(
            interface=name,
            dhcp4=True,
        )
        assert req.interface == name


def test_host_interface_rejects_shell_injection_in_name() -> None:
    """Interface field must reject shell metacharacters."""
    with pytest.raises(ValidationError):
        HostInterfacePutRequest(
            interface="eth0;rm -rf /",
            dhcp4=True,
        )


def test_client_gateway_upstream_parent_persists(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """PUT persists upstream parent proxy fields in Redis."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    payload = {
        "gateway_host": "10.0.1.50",
        "http_port": 80,
        "https_port": 443,
        "bypass_list": ["localhost"],
        "upstream_parent_proxy_host": "parent-swg.corp.local",
        "upstream_parent_proxy_port": 8080,
    }
    with TestClient(app_main.app) as client:
        put = client.put(
            "/admin/network/client-gateway",
            json=payload,
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert put.status_code == 200
        got = client.get("/admin/network/client-gateway", headers={"Authorization": f"Bearer {tok}"})
    assert got.status_code == 200
    body = got.json()
    assert body["upstream_parent_proxy_host"] == "parent-swg.corp.local"
    assert body["upstream_parent_proxy_port"] == 8080
    stored = json.loads(rds.kv["swg:client_gateway_profile"])
    assert stored["upstream_parent_proxy_host"] == "parent-swg.corp.local"
    assert stored["upstream_parent_proxy_port"] == 8080


def test_client_gateway_upstream_rejects_shell_chars(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Upstream parent proxy host rejects shell metacharacters."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/client-gateway",
            json={
                "gateway_host": "10.0.1.50",
                "http_port": 80,
                "https_port": 443,
                "bypass_list": [],
                "upstream_parent_proxy_host": "proxy.corp;curl",
                "upstream_parent_proxy_port": 8080,
            },
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422


def test_client_gateway_upstream_requires_port_pair() -> None:
    """Upstream parent proxy host and port must be supplied together."""
    with pytest.raises(ValidationError):
        ClientGatewayPutRequest(
            gateway_host="10.0.1.50",
            upstream_parent_proxy_host="parent.corp.local",
            upstream_parent_proxy_port=None,
        )
