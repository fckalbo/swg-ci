"""W2-D fix round 1: POST /audit/edge-decisions is envoy-wasm only (no DEV fallback)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.fixture
def edge_client(monkeypatch, tmp_path):
    _patch_lifespan_deps(monkeypatch)
    # Development setting on: DEV fallback must still be refused for this route.
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    monkeypatch.setattr(config_mod, "ENVIRONMENT", "development")
    return TestClient(app_main.app)


def _record(**extra):
    base = {
        "ts_ms": 1_700_000_000_000,
        "client_ip": "10.1.1.1",
        "method": "GET",
        "host": "evil.example",
        "port": 443,
        "path_hash": "a" * 64,
        "verdict": "block",
        "decided_by": "l1_block_list",
        "status": 403,
        "response_flags": "-",
        "bytes_out": 0,
        "request_id": "req-1",
    }
    base.update(extra)
    return base


def test_edge_decisions_refuses_user_classify_token(edge_client, monkeypatch, tmp_path):
    user = _mint_bearer(
        monkeypatch,
        tmp_path,
        roles=["classifier"],
        tenant_id="global",
        sub="alice@corp",
        audience=config_mod.JWT_AUDIENCE_CLASSIFY,
    )
    r = edge_client.post(
        "/audit/edge-decisions",
        headers={"Authorization": f"Bearer {user}"},
        json={"records": [_record()]},
    )
    assert r.status_code == 403, r.text


def test_edge_decisions_refuses_device_token(edge_client, monkeypatch, tmp_path):
    device = _mint_bearer(
        monkeypatch,
        tmp_path,
        roles=["device"],
        tenant_id="global",
        sub="device-123",
        audience=config_mod.JWT_AUDIENCE_CLASSIFY,
    )
    r = edge_client.post(
        "/audit/edge-decisions",
        headers={"Authorization": f"Bearer {device}"},
        json={"records": [_record()]},
    )
    assert r.status_code == 403, r.text


def test_edge_decisions_refuses_missing_token_even_with_dev_fallback(edge_client):
    r = edge_client.post("/audit/edge-decisions", json={"records": [_record()]})
    assert r.status_code in (401, 403), r.text


def test_edge_decisions_refuses_dev_anonymous_identity(edge_client, monkeypatch, tmp_path):
    """Invalid classify JWT must not fall through to DEV anonymous on this route."""
    r = edge_client.post(
        "/audit/edge-decisions",
        headers={"Authorization": "Bearer not-a-jwt"},
        json={"records": [_record()]},
    )
    assert r.status_code in (401, 403), r.text


def test_edge_decisions_accepts_envoy_wasm_only(edge_client, monkeypatch, tmp_path):
    wasm = _mint_bearer(
        monkeypatch,
        tmp_path,
        roles=["service"],
        tenant_id="global",
        sub="envoy-wasm",
        audience=config_mod.JWT_AUDIENCE_CLASSIFY,
    )
    r = edge_client.post(
        "/audit/edge-decisions",
        headers={"Authorization": f"Bearer {wasm}"},
        json={"records": [_record()]},
    )
    assert r.status_code == 200, r.text
    assert r.json().get("ok") is True
