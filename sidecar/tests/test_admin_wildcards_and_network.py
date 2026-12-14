"""Admin wildcard and SNI bypass routes (Redis + audit)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

import json

from sidecar.app import admin_network
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import get_tenant_key
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.fixture
def _keys():
    tenant = "t-acme"
    return {
        "tenant": tenant,
        "sug": get_tenant_key("swg:suggested_wildcards", tenant_id=tenant),
        "act": get_tenant_key("swg:active_wildcards", tenant_id=tenant),
        "wm": get_tenant_key("swg:wildcard_meta", tenant_id=tenant),
        "bl": get_tenant_key("swg:blocklist", tenant_id=tenant),
    }


# The host-rendered proxy guard (proxy-dns.json) the sidecar renders listeners.yaml from (F-001).
GUARD = {"version": 1, "resolvers": [{"address": "10.9.8.7", "port": 53}], "resolver_source": "test",
         "appliance_addresses": ["10.0.2.15", "10.0.3.15"]}
NOT_APPLIED_MISSING = ("Saved, but not applied to Envoy: {path} is missing: render the Envoy configs on the host "
                       "first. The proxy destination guard (F-001) refuses to write listeners.yaml without it.")


@pytest.fixture
def guard_file(tmp_path, monkeypatch):
    path = tmp_path / "proxy-dns.json"
    path.write_text(json.dumps(GUARD), encoding="utf-8")
    monkeypatch.setattr(admin_network, "PROXY_GUARD_FILE", path)
    return path


@pytest.fixture
def no_guard_file(tmp_path, monkeypatch):
    path = tmp_path / "absent" / "proxy-dns.json"
    monkeypatch.setattr(admin_network, "PROXY_GUARD_FILE", path)
    return path


def test_wildcards_approve_flow(monkeypatch: pytest.MonkeyPatch, tmp_path, _keys) -> None:
    """Verify wildcards approve flow."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    w = "*.phish.example"
    rds.sets[_keys["sug"]] = {w}
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "sync_active_wildcard_bases", AsyncMock())

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id=_keys["tenant"])

    with TestClient(app_main.app) as client:
        g = client.get("/admin/wildcards/suggested", headers={"Authorization": f"Bearer {tok}"})
    assert g.status_code == 200
    assert "*.phish.example" in g.json()["wildcards"]

    with TestClient(app_main.app) as client:
        p = client.post(
            "/admin/wildcards/approve",
            json={"domain": w},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert p.status_code == 200
    assert w in rds.sets.get(_keys["act"], set())
    assert w not in rds.sets.get(_keys["sug"], set())
    database_mod.sync_active_wildcard_bases.assert_awaited()


def test_wildcards_auditor_forbidden(monkeypatch: pytest.MonkeyPatch, tmp_path, _keys) -> None:
    """Verify wildcards auditor forbidden."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"], tenant_id=_keys["tenant"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/wildcards/suggested", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403


def test_sni_bypass_add_writes_file_and_redis(monkeypatch: pytest.MonkeyPatch, tmp_path, _keys, guard_file) -> None:
    """Verify sni bypass add writes file and redis."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    out = tmp_path / "listeners.yaml"
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(out))
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", [])

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], tenant_id=_keys["tenant"])

    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/network/sni-bypass",
            json={"domain": "bypass.example"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    assert "bypass.example" in rds.sets.get(f"swg:sni_bypass:{_keys['tenant']}", set())  # per tenant now
    assert out.is_file()
    # The Envoy bypass chain is disabled (all TLS inspected): stored, listener file rewritten, not applied.
    assert "bypass.example" not in out.read_text()
    assert "amastan-proxy-dest-guard v1 sha256=" in out.read_text()
    assert r.json() == {"status": "added", "domain": "bypass.example"}   # applied: no not_applied field


def test_sni_bypass_delete_with_body(monkeypatch: pytest.MonkeyPatch, tmp_path, _keys, guard_file) -> None:
    """Verify sni bypass delete with body."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    rds.sets[f"swg:sni_bypass:{_keys['tenant']}"] = {"x.com"}
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    out = tmp_path / "listeners.yaml"
    out.write_text("old")
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(out))
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", [])

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], tenant_id=_keys["tenant"])

    with TestClient(app_main.app) as client:
        r = client.delete(  # domain is a query parameter (as the Admin UI sends it)
            "/admin/network/sni-bypass",
            params={"domain": "x.com"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    assert "x.com" not in rds.sets.get(f"swg:sni_bypass:{_keys['tenant']}", set())
    assert r.json() == {"status": "removed", "domain": "x.com"}
    assert "amastan-proxy-dest-guard v1 sha256=" in out.read_text()   # rewritten, not "old"


def _sni_client(monkeypatch, tmp_path, _keys, rds, out):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(out))
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", [])
    return _mint_bearer(monkeypatch, tmp_path, roles=["admin"], tenant_id=_keys["tenant"])


def test_sni_bypass_add_without_guard_is_saved_but_says_not_applied(monkeypatch, tmp_path, _keys, no_guard_file) -> None:
    """Fix round 3: the refusal stays (fail closed), and the API says the change is saved but not applied."""
    rds = PolicyRedis()
    out = tmp_path / "listeners.yaml"
    out.write_text("OLD\n")
    tok = _sni_client(monkeypatch, tmp_path, _keys, rds, out)
    with TestClient(app_main.app) as client:
        r = client.post("/admin/network/sni-bypass", json={"domain": "bypass.example"},
                        headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert "bypass.example" in rds.sets.get(f"swg:sni_bypass:{_keys['tenant']}", set())   # the save is kept
    assert out.read_text() == "OLD\n"                                                   # nothing reached Envoy
    assert r.json() == {"status": "added", "domain": "bypass.example",
                        "not_applied": NOT_APPLIED_MISSING.format(path=no_guard_file)}


def test_sni_bypass_remove_without_guard_is_saved_but_says_not_applied(monkeypatch, tmp_path, _keys, no_guard_file) -> None:
    rds = PolicyRedis()
    rds.sets[f"swg:sni_bypass:{_keys['tenant']}"] = {"x.com"}
    out = tmp_path / "listeners.yaml"
    out.write_text("OLD\n")
    tok = _sni_client(monkeypatch, tmp_path, _keys, rds, out)
    with TestClient(app_main.app) as client:
        r = client.delete("/admin/network/sni-bypass", params={"domain": "x.com"},
                          headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert "x.com" not in rds.sets.get(f"swg:sni_bypass:{_keys['tenant']}", set())
    assert out.read_text() == "OLD\n"
    assert r.json() == {"status": "removed", "domain": "x.com",
                        "not_applied": NOT_APPLIED_MISSING.format(path=no_guard_file)}


def test_sni_bypass_add_when_the_write_fails_says_not_applied(monkeypatch, tmp_path, _keys, guard_file) -> None:
    rds = PolicyRedis()
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    out = blocker / "listeners.yaml"          # the parent is a file: the write fails
    tok = _sni_client(monkeypatch, tmp_path, _keys, rds, out)
    with TestClient(app_main.app) as client:
        r = client.post("/admin/network/sni-bypass", json={"domain": "bypass.example"},
                        headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert "bypass.example" in rds.sets.get(f"swg:sni_bypass:{_keys['tenant']}", set())
    body = r.json()
    assert body["status"] == "added"
    assert body["not_applied"].startswith(f"Saved, but not applied to Envoy: cannot write {out}: ")
