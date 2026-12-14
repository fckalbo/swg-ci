"""P3: GET materialises placeholder client gateway with compare-and-set and system audit."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

DATA_IP = "10.213.3.15"
FQDN = "swg-gw.corp.example"
PLACEHOLDER = {
    "gateway_host": "127.0.0.1",
    "http_port": 80,
    "https_port": 443,
    "bypass_list": ["localhost"],
}


def _get(client: TestClient, tok: str) -> TestClient:
    return client.get("/admin/network/client-gateway", headers={"Authorization": f"Bearer {tok}"})


@pytest.fixture
def appliance(monkeypatch: pytest.MonkeyPatch, tmp_path) -> tuple[TestClient, str, PolicyRedis, object]:
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    meta, audit = _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA_IP)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    client = TestClient(app_main.app)
    return client, tok, rds, audit


def test_get_sync_writes_once_and_records_system_audit(appliance) -> None:
    client, tok, rds, audit = appliance
    with client:
        assert _get(client, tok).status_code == 200
        assert _get(client, tok).status_code == 200
    stored = json.loads(rds.kv["swg:client_gateway_profile"])
    assert stored["gateway_host"] == DATA_IP
    sync_rows = [r for r in audit.rows if r.get("action") == "client_gateway_get_sync"]
    assert len(sync_rows) == 1
    assert sync_rows[0]["user_id"] == "system"
    assert sync_rows[0]["details"]["gateway_host"] == DATA_IP


def test_get_sync_cas_does_not_clobber_concurrent_put(appliance) -> None:
    client, tok, rds, audit = appliance
    rds.kv["swg:client_gateway_profile"] = json.dumps(PLACEHOLDER)
    with client:
        put = client.put(
            "/admin/network/client-gateway",
            json={**PLACEHOLDER, "gateway_host": FQDN},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert put.status_code == 200
        assert _get(client, tok).status_code == 200
    assert json.loads(rds.kv["swg:client_gateway_profile"])["gateway_host"] == FQDN
    assert not [r for r in audit.rows if r.get("action") == "client_gateway_get_sync"]


def test_get_sync_skipped_when_swg_data_ip_unset(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from sidecar.app import admin_network_host as anh

    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "")
    monkeypatch.setattr(anh, "_resolve_appliance_gateway_ipv4", AsyncMock(return_value=None))
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    rds.kv["swg:client_gateway_profile"] = json.dumps(PLACEHOLDER)
    with TestClient(app_main.app) as client:
        r = _get(client, tok)
    assert r.status_code == 200
    assert r.json()["gateway_host"] == ""
    assert r.json()["suggested_gateway_host"] is None
    assert json.loads(rds.kv["swg:client_gateway_profile"])["gateway_host"] == "127.0.0.1"


def test_auditor_get_forbidden_and_does_not_materialise(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    audit_meta, audit = _audit_setup(monkeypatch)
    _ = audit_meta
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA_IP)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    rds.kv["swg:client_gateway_profile"] = json.dumps(PLACEHOLDER)
    with TestClient(app_main.app) as client:
        assert _get(client, tok).status_code == 403
    assert json.loads(rds.kv["swg:client_gateway_profile"])["gateway_host"] == "127.0.0.1"
    assert not audit.rows