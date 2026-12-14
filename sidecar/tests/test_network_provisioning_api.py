"""Admin network provisioning routes (host-agent proxy)."""

from __future__ import annotations

import ipaddress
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

_DESIRED = NetworkDesiredDocument(
    management=InterfaceDesiredConfig(
        interface="enp1s0",
        ipv4=HostInterfaceIpv4Config(
            address=ipaddress.IPv4Address("10.0.1.50"),
            prefix_length=24,
            gateway=ipaddress.IPv4Address("10.0.1.1"),
        ),
    ),
    data=DataInterfaceDesiredConfig(
        interface="enp2s0",
        ipv4=HostInterfaceIpv4Config(
            address=ipaddress.IPv4Address("10.10.0.2"),
            prefix_length=24,
        ),
    ),
)


def test_network_status_requires_appliance_mode(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", False)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/status", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 404


def test_network_status_from_host_agent(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    mock_status = NetworkStatusResponse(
        state="BOOTSTRAP",
        setup_required=True,
        agent_reachable=True,
    )
    with patch(
        "sidecar.app.admin_network_host.fetch_network_status",
        new=AsyncMock(return_value=mock_status),
    ):
        tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
        with TestClient(app_main.app) as client:
            r = client.get("/admin/network/status", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert r.json()["state"] == "BOOTSTRAP"
    assert r.json()["setup_required"] is True


def test_network_desired_put(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    with patch(
        "sidecar.app.admin_network_host.put_network_desired",
        new=AsyncMock(return_value=_DESIRED),
    ):
        tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
        with TestClient(app_main.app) as client:
            r = client.put(
                "/admin/network/desired",
                json=_DESIRED.model_dump(mode="json"),
                headers={"Authorization": f"Bearer {tok}"},
            )
    assert r.status_code == 200
    assert r.json()["management"]["interface"] == "enp1s0"


def test_network_desired_put_isolated_without_data_rejected(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    body = {
        "schema_version": 2,
        "plane_isolation": "isolated",
        "management": {"interface": "enp1s0", "dhcp4": True},
    }
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/desired",
            json=body,
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422


def test_network_isolation_get(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    isolated = _DESIRED.model_copy(update={"plane_isolation": "isolated"})
    with (
        patch(
            "sidecar.app.admin_network_host.fetch_network_desired",
            new=AsyncMock(return_value=isolated),
        ),
        patch(
            "sidecar.app.admin_network_host.fetch_network_applied",
            new=AsyncMock(return_value=None),
        ),
    ):
        tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
        with TestClient(app_main.app) as client:
            r = client.get("/admin/network/isolation", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "isolated"
    assert body["can_isolate"] is True
    assert body["management_interface"] == "enp1s0"
    assert body["data_interface"] == "enp2s0"
    assert body["management_address"] == "10.0.1.50"
    assert "10.0.1.50/32" in body["management_prefixes"]


def test_network_desired_get(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    with patch(
        "sidecar.app.admin_network_host.fetch_network_desired",
        new=AsyncMock(return_value=_DESIRED),
    ):
        tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
        with TestClient(app_main.app) as client:
            r = client.get("/admin/network/desired", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert r.json()["management"]["interface"] == "enp1s0"


def test_network_apply_confirm_rollback(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with (
        patch(
            "sidecar.app.admin_network_host.apply_network",
            new=AsyncMock(return_value={"status": "trial_started", "state": "PROVISIONING"}),
        ),
        patch(
            "sidecar.app.admin_network_host.confirm_network",
            new=AsyncMock(return_value={"status": "committed", "state": "CONFIGURED"}),
        ),
        patch(
            "sidecar.app.admin_network_host.rollback_network",
            new=AsyncMock(return_value={"status": "rolled_back", "state": "BOOTSTRAP"}),
        ),
        patch(
            "sidecar.app.admin_network_host.fetch_network_desired",
            new=AsyncMock(return_value=_DESIRED),
        ),
        patch(
            "sidecar.app.admin_network_host.fetch_network_applied",
            new=AsyncMock(return_value=_DESIRED),
        ),
    ):
        with TestClient(app_main.app) as client:
            headers = {"Authorization": f"Bearer {tok}"}
            assert client.post("/admin/network/apply", headers=headers).status_code == 200
            assert client.post("/admin/network/confirm", headers=headers).status_code == 200
            assert client.post("/admin/network/rollback", headers=headers).status_code == 200
