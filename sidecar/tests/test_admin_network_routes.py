"""Admin network SNI bypass and DNS resolver routes (H7-27)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def test_sni_bypass_list_empty(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """GET /admin/network/sni-bypass returns empty set when Redis has no members."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/sni-bypass", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    body = r.json()  # paginated response now
    assert body["domains"] == [] and body["total"] == 0 and body["page"] == 1


def test_sni_bypass_add_rejects_empty_domain(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """POST /admin/network/sni-bypass validates non-empty domain."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", [])
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/network/sni-bypass",
            json={"domain": "   "},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422


def test_sni_bypass_auditor_forbidden(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Auditor role cannot mutate SNI bypass list."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/network/sni-bypass",
            json={"domain": "x.example"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 403


def test_dns_auditor_cannot_read(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Auditor role cannot read the gateway resolvers (admin only)."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/dns", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403


def test_dns_get_invalid_resolver_file_is_503(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """C-04: a corrupt proxy-dns.json is an error, not an empty or default list."""
    from sidecar.app import admin_network_dns

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    bad = tmp_path / "proxy-dns.json"
    bad.write_text("not-json", encoding="utf-8")
    monkeypatch.setattr(admin_network_dns, "GUARD_FILE", bad)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/dns", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 503
    assert "resolvers" not in r.json()


def test_dns_invalid_resolver_address_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Replaces the old PUT "invalid IP is 422" check: a non-IP resolver in force is refused (503), never shown or used."""
    import json as _json

    from sidecar.app import admin_network_dns

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    bad = tmp_path / "proxy-dns.json"
    bad.write_text(
        _json.dumps(
            {
                "version": 1,
                "resolvers": [{"address": "not-an-ip", "port": 53}],
                "resolver_source": "SWG_PROXY_DNS_RESOLVERS (.env)",
                "appliance_addresses": ["10.20.0.5"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(admin_network_dns, "GUARD_FILE", bad)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        g = client.get("/admin/network/dns", headers={"Authorization": f"Bearer {tok}"})
        v = client.post(
            "/admin/network/dns/verify",
            json={"hostname": "example.com"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        p = client.put(
            "/admin/network/dns",
            json={"resolvers": ["not-an-ip"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert g.status_code == 503 and "not-an-ip" not in str(g.json().get("resolvers"))
    assert v.status_code == 503
    assert p.status_code == 405


def test_dns_auditor_cannot_write(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Replaces "auditor cannot PUT (403)": the write route is gone, so the answer is exactly 405."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/dns",
            json={"resolvers": ["1.1.1.1"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 405
    assert rds.kv.get("swg:dns_resolvers") is None


def test_sni_bypass_add_makes_no_envoy_admin_post(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """POST /admin/network/sni-bypass never POSTs to an Envoy admin URL (no listener drain)."""
    import httpx

    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", ["http://envoy-a:9901", "http://envoy-b:9901"])
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(tmp_path / "listeners.yaml"))
    posts: list[str] = []

    async def _record_async_post(self, url, *a, **k):
        posts.append(str(url))
        return httpx.Response(200, request=httpx.Request("POST", str(url)))

    async def _record_async_send(self, request, *a, **k):
        posts.append(str(request.url))
        return httpx.Response(200, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "post", _record_async_post)
    monkeypatch.setattr(httpx.AsyncClient, "send", _record_async_send)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/network/sni-bypass",
            json={"domain": "bypass.example"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    assert r.json()["status"] == "added"
    assert posts == []
