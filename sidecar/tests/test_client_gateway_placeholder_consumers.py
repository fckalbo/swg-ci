"""P3 / fix round 2: what each client-gateway consumer publishes while Redis still holds 127.0.0.1."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_network_host as anh
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.pilot import desired_state as ds
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

DATA_IP = "10.213.3.15"
PLACEHOLDER = {
    "gateway_host": "127.0.0.1",
    "http_port": 80,
    "https_port": 443,
    "bypass_list": ["localhost"],
}


class _License:
    def has_feature(self, _feature) -> bool:
        return False


@pytest.fixture
def appliance(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA_IP)
    return monkeypatch


@pytest.mark.asyncio
async def test_desired_state_never_publishes_a_stored_placeholder(
    appliance: pytest.MonkeyPatch,
) -> None:
    """A stored placeholder (127.0.0.1) is replaced by the data address before any admin opens the page.

    This test documented the gap while the console task (W2-I) was merged alone; the Windows-agent
    task (W2-Q) closed it in desired_state.resolve_client_gateway_host.
    """
    rds = PolicyRedis()
    rds.kv["swg:client_gateway_profile"] = json.dumps(PLACEHOLDER)
    appliance.setattr(database_mod, "redis_client", rds)
    monkeypatch_ds(appliance)
    state = await ds.build_desired_state("global", "pc-1")
    assert state["network"]["gateway_host"] == DATA_IP
    assert state["network"]["proxy_mode"] == "direct"


@pytest.mark.asyncio
async def test_desired_state_publishes_data_ip_after_get_syncs_placeholder(
    appliance: pytest.MonkeyPatch, tmp_path
) -> None:
    """Windows agent desired state must not keep 127.0.0.1 once the API has synced the placeholder."""
    rds = PolicyRedis()
    rds.kv["swg:client_gateway_profile"] = json.dumps(PLACEHOLDER)
    _patch_lifespan_deps(appliance)
    appliance.setattr(database_mod, "redis_client", rds)
    _audit_setup(appliance)
    tok = _mint_bearer(appliance, tmp_path, roles=["superadmin"])

    with TestClient(app_main.app) as client:
        got = client.get(
            "/admin/network/client-gateway",
            headers={"Authorization": f"Bearer {tok}", "Host": "console.evil.example"},
        )
    assert got.status_code == 200
    body = got.json()
    assert body["suggested_gateway_host"] == DATA_IP
    assert body["gateway_host"] == DATA_IP
    stored = json.loads(rds.kv["swg:client_gateway_profile"])
    assert stored["gateway_host"] == DATA_IP

    monkeypatch_ds(appliance)
    state = await ds.build_desired_state("global", "pc-1")
    assert state["network"]["gateway_host"] == DATA_IP
    assert state["network"]["proxy_mode"] == "direct"
    assert state["network"]["http_port"] == 80
    assert "127.0.0.1" not in state["network"]["gateway_host"]
    assert state["dns"]["resolver_host"] == DATA_IP


def test_get_api_reports_placeholder_until_sync(
    appliance: pytest.MonkeyPatch, tmp_path
) -> None:
    """Fresh default (no Redis) must not hand CLI a loopback gateway_host when SWG_DATA_IP is set."""
    rds = PolicyRedis()
    _patch_lifespan_deps(appliance)
    appliance.setattr(database_mod, "redis_client", rds)
    _audit_setup(appliance)
    tok = _mint_bearer(appliance, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/client-gateway", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    body = r.json()
    assert body["suggested_gateway_host"] == DATA_IP
    assert body["gateway_host"] != "127.0.0.1"
    assert body["gateway_host"] == "" or body["gateway_host"] == DATA_IP


def monkeypatch_ds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 1, "endpoint": {"enforce": True}}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(return_value={"browsers": []}),
    )
    monkeypatch.setattr(
        "sidecar.app.certificates.load_trust_material",
        lambda: {"ca_fingerprint": "aa", "ca_cert_pem": "PEM"},
    )
    monkeypatch.setattr(ds.config, "PILOT_DEFAULT_GATEWAY_HOST", "")
    monkeypatch.setattr(ds.config, "SWG_DATA_IP", DATA_IP)


@pytest.mark.asyncio
async def test_resolve_published_gateway_host_strips_placeholder(appliance: pytest.MonkeyPatch) -> None:
    """Helper used when materializing Redis for downstream consumers."""
    assert anh.resolve_published_gateway_host("127.0.0.1", DATA_IP) == DATA_IP
    assert anh.resolve_published_gateway_host("127.0.0.1", None) == ""
    assert anh.resolve_published_gateway_host("192.0.2.10", DATA_IP) == "192.0.2.10"