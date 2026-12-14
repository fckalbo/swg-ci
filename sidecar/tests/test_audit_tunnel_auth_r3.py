"""W2-D fix round 3: POST /audit/tunnel is envoy-wasm only (same gate as edge-decisions)."""

from __future__ import annotations

import inspect

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import classifier_routes
from sidecar.app import main as app_main
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.fixture
def tunnel_client(monkeypatch, tmp_path):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    monkeypatch.setattr(config_mod, "ENVIRONMENT", "development")
    return TestClient(app_main.app)


def _body(**extra):
    base = {"url": "https://evil.example:443", "verdict": "block", "client_ip": "10.1.1.1"}
    base.update(extra)
    return base


def test_tunnel_refuses_user_classify_token(tunnel_client, monkeypatch, tmp_path):
    user = _mint_bearer(
        monkeypatch,
        tmp_path,
        roles=["classifier"],
        tenant_id="global",
        sub="alice@corp",
        audience=config_mod.JWT_AUDIENCE_CLASSIFY,
    )
    r = tunnel_client.post(
        "/audit/tunnel",
        headers={"Authorization": f"Bearer {user}"},
        json=_body(),
    )
    assert r.status_code == 403, r.text


def test_tunnel_refuses_device_token(tunnel_client, monkeypatch, tmp_path):
    device = _mint_bearer(
        monkeypatch,
        tmp_path,
        roles=["device"],
        tenant_id="global",
        sub="device-123",
        audience=config_mod.JWT_AUDIENCE_CLASSIFY,
    )
    r = tunnel_client.post(
        "/audit/tunnel",
        headers={"Authorization": f"Bearer {device}"},
        json=_body(),
    )
    assert r.status_code == 403, r.text


def test_tunnel_refuses_missing_token_even_with_dev_fallback(tunnel_client):
    r = tunnel_client.post("/audit/tunnel", json=_body())
    assert r.status_code in (401, 403), r.text


def test_tunnel_accepts_envoy_wasm_filter_token(tunnel_client, monkeypatch, tmp_path):
    """Real route + filter token: the Wasm stand-in used by live CONNECT tests must keep working."""
    wasm = _mint_bearer(
        monkeypatch,
        tmp_path,
        roles=["service"],
        tenant_id="global",
        sub="envoy-wasm",
        audience=config_mod.JWT_AUDIENCE_CLASSIFY,
    )
    r = tunnel_client.post(
        "/audit/tunnel",
        headers={"Authorization": f"Bearer {wasm}"},
        json=_body(verdict="allow", url="https://ok.example:443"),
    )
    assert r.status_code == 200, r.text
    assert r.json().get("ok") is True


def test_tunnel_and_edge_both_use_require_envoy_wasm_identity():
    """Inventory gate: both filter Activity writers use the same dependency."""
    tun = inspect.signature(classifier_routes.audit_tunnel)
    edge = inspect.signature(classifier_routes.audit_edge_decisions)
    for name, sig in (("audit_tunnel", tun), ("audit_edge_decisions", edge)):
        dep = sig.parameters["identity"].default
        # FastAPI Depends wraps the callable
        call = getattr(dep, "dependency", None) or dep
        assert getattr(call, "__name__", "") == "require_envoy_wasm_identity", name
