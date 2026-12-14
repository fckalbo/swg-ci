"""W2-B1 (W2-A review P3-4): the edge bundle carries the port list the Wasm filter applies to plain HTTP and
upgrades: 80, 443 and the admin's CONNECT ports (``PUT /admin/network/connect-ports``). It rides on the
60 s refresh (``GET /edge-policy/bundle``), so an admin change reaches the filter without a snapshot rebuild.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import connect_policy as cp
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.edge_policy import snapshot_builder


@pytest.fixture
def bundle_env(monkeypatch, tmp_path):
    """The main app with an admin bearer and the Wasm service's bearer (sub envoy-wasm)."""
    from sidecar.tests.test_admin_routes_coverage import _audit_setup
    from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

    policy = tmp_path / "policy"
    policy.mkdir()
    (policy / "wasm_plugin_config.json").write_text(
        json.dumps({"content_hash": "h1", "policy_bundle": json.dumps({"version": 7})}), encoding="utf-8")
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(policy))
    _patch_lifespan_deps(monkeypatch)
    _audit_setup(monkeypatch)
    admin = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], tenant_id="global")
    wasm = _mint_bearer(monkeypatch, tmp_path, roles=["service"], tenant_id="global", sub="envoy-wasm",
                        audience=config_mod.JWT_AUDIENCE_CLASSIFY)
    return {"Authorization": f"Bearer {admin}"}, {"Authorization": f"Bearer {wasm}"}


def test_the_bundle_carries_80_443_and_the_admin_ports(bundle_env) -> None:
    admin, wasm = bundle_env
    with TestClient(app_main.app) as client:
        before = client.get("/edge-policy/bundle", headers=wasm)
        put = client.put("/admin/network/connect-ports", json={"ports": [8443, 993]}, headers=admin)
        after = client.get("/edge-policy/bundle", headers=wasm).json()
        client.put("/admin/network/connect-ports", json={"ports": []}, headers=admin)
        cleared = client.get("/edge-policy/bundle", headers=wasm).json()
    assert before.status_code == 200, before.text
    assert before.json()["http_ports"] == [80, 443]
    assert before.json()["version"] == 7, "the L1 bundle is unchanged"
    assert put.status_code == 200
    assert after["http_ports"] == [80, 443, 993, 8443], "follows the admin API"
    assert after["connect_ports"] == [443, 993, 8443], "CONNECT list has no implicit 80 (P4-1)"
    assert cleared["http_ports"] == [80, 443]
    assert cleared["connect_ports"] == [443]


def test_the_port_list_is_built_in_the_snapshot_builder(bundle_env) -> None:
    with TestClient(app_main.app) as client:
        async def _seed():
            await database_mod.redis_client.sadd(cp.PORTS_KEY, "8080", "not-a-port", "0", "70000", "²")
            return await snapshot_builder.effective_http_ports()

        ports = client.portal.call(_seed)
    assert ports == [80, 443, 8080], "invalid stored entries are left out, as for CONNECT"


def test_an_unreadable_port_list_is_left_out_so_the_filter_keeps_its_own(bundle_env, monkeypatch, caplog) -> None:
    """Never a shorter list because of a Redis blip: the key is left out and the filter keeps the list it has
    (80 and 443 only until a first bundle arrives: fail closed)."""
    _admin, wasm = bundle_env

    async def _down(*_a, **_k):
        raise ConnectionError("redis down")

    with TestClient(app_main.app) as client:
        monkeypatch.setattr(database_mod.redis_client, "smembers", _down)
        r = client.get("/edge-policy/bundle", headers=wasm)
    assert r.status_code == 200
    assert "http_ports" not in r.json()
    assert "connect_ports" not in r.json()
    assert sum("port list left out" in m for m in caplog.messages) == 2


def test_the_bundle_is_200_with_ports_when_the_snapshot_file_is_missing(
    bundle_env, tmp_path, monkeypatch, caplog
) -> None:
    """Port lists do not depend on an on-disk snapshot (W2-B1 fix round 4)."""
    empty = tmp_path / "no-snapshot"
    empty.mkdir()
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(empty))
    _wasm = bundle_env[1]
    with TestClient(app_main.app) as client:
        r = client.get("/edge-policy/bundle", headers=_wasm)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["version"] == 0
    assert body["bundle"] is None
    assert body["http_ports"] == [80, 443]
    assert body["connect_ports"] == [443]
    assert any("wasm_plugin_config.json missing" in m for m in caplog.messages)


def test_the_bundle_is_200_with_ports_when_the_snapshot_file_is_unreadable(
    bundle_env, tmp_path, monkeypatch, caplog
) -> None:
    bad = tmp_path / "policy-unreadable"
    bad.mkdir(exist_ok=True)
    (bad / "wasm_plugin_config.json").write_text("{not-json", encoding="utf-8")
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(bad))
    _wasm = bundle_env[1]
    with TestClient(app_main.app) as client:
        r = client.get("/edge-policy/bundle", headers=_wasm)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["version"] == 0 and body["bundle"] is None
    assert body["http_ports"] == [80, 443]
    assert any("bundle read failed" in m or "unreadable" in m for m in caplog.messages)


def test_only_the_wasm_identity_gets_the_bundle(bundle_env, monkeypatch, tmp_path) -> None:
    from sidecar.tests.test_logs_api import _mint_bearer

    other = _mint_bearer(monkeypatch, tmp_path, roles=["service"], tenant_id="global", sub="alice",
                         audience=config_mod.JWT_AUDIENCE_CLASSIFY)
    with TestClient(app_main.app) as client:
        r = client.get("/edge-policy/bundle", headers={"Authorization": f"Bearer {other}"})
    assert r.status_code == 403 and "http_ports" not in r.text
