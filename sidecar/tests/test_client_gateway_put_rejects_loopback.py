"""P2 / fix round 2: PUT /admin/network/client-gateway must refuse loopback gateway_host.

The Admin UI already blocks loopback; a superadmin can bypass with curl until the model rejects it.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

DOC_IPV4 = "192.0.2.10"
_BYPASS = ["localhost", "127.0.0.1", "*.local"]


def _put(client: TestClient, tok: str, host: str) -> int:
    return client.put(
        "/admin/network/client-gateway",
        json={
            "gateway_host": host,
            "http_port": 80,
            "https_port": 443,
            "bypass_list": list(_BYPASS),
        },
        headers={"Authorization": f"Bearer {tok}"},
    ).status_code


@pytest.fixture
def appliance(monkeypatch: pytest.MonkeyPatch, tmp_path) -> tuple[TestClient, str, PolicyRedis]:
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    client = TestClient(app_main.app)
    return client, tok, rds


@pytest.mark.parametrize(
    "bad",
    [
        "127.0.0.1",
        "127.0.0.1.",
        "127.1.1.1",
        "127.1.1.1.",
        "0.0.0.0.",
        "169.254.1.1.",
        "10..0.1",
        ".10.0.0.5",
        "gw..corp.example",
        "10.0.0.5..",
        "0.0.0.0",
        "::1",
        "::ffff:127.0.0.1",
        "2130706433",
        "0x7f000001",
        "localhost",
        "LOCALHOST",
        "localhost.",
        "LocalHost.",
        "127.1",
        "0x7f.1",
        "127.000.000.001",
        "0177.0.0.1",
        "169.254.1.1",
    ],
)
def test_client_gateway_put_rejects_loopback_or_localhost(
    appliance: tuple[TestClient, str, PolicyRedis], bad: str
) -> None:
    client, tok, rds = appliance
    with client:
        status = _put(client, tok, bad)
        assert status == 422
    assert "swg:client_gateway_profile" not in rds.kv


@pytest.mark.parametrize("bad", ["2130706433", "0x7f000001"])
def test_client_gateway_put_rejects_non_quad_ipv4_literal(
    appliance: tuple[TestClient, str, PolicyRedis], bad: str
) -> None:
    client, tok, rds = appliance
    with client:
        assert _put(client, tok, bad) == 422
    assert "swg:client_gateway_profile" not in rds.kv


def test_client_gateway_put_accepts_lan_ipv4_and_hostname(
    appliance: tuple[TestClient, str, PolicyRedis],
) -> None:
    client, tok, rds = appliance
    with client:
        for host in (DOC_IPV4, "swg-gw.corp.example", "localtest.me"):
            rds.kv.clear()
            status = _put(client, tok, host)
            assert status == 200
            stored = json.loads(rds.kv["swg:client_gateway_profile"])
            assert stored["gateway_host"] == host

def test_client_gateway_put_stores_an_absolute_name_without_its_trailing_dot(
    appliance: tuple[TestClient, str, PolicyRedis],
) -> None:
    """`host.` and `host` are the same host; one spelling is stored, so no consumer has to normalise."""
    import json as _json

    client, tok, rds = appliance
    with client:
        assert _put(client, tok, "10.0.0.5.") == 200
        assert _json.loads(rds.kv["swg:client_gateway_profile"])["gateway_host"] == "10.0.0.5"
        assert _put(client, tok, "gw-01.corp.example.") == 200
        assert _json.loads(rds.kv["swg:client_gateway_profile"])["gateway_host"] == "gw-01.corp.example"
