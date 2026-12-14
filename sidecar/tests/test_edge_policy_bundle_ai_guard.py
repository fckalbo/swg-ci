"""The edge-policy bundle carries the live AI app list and fail modes (Plan 5, task 7)."""

from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import config
from sidecar.app.ai_pack import gate, policy_store
from sidecar.app.ai_pack.policy_model import StoredPolicy
from sidecar.app.ai_pack.policy_store import StoreUnreadable, build_policy
from sidecar.app.auth import Identity, get_current_identity
from sidecar.app.edge_policy import bundle_route


@pytest.fixture
def wasm_client(tmp_path, monkeypatch):
    (tmp_path / "wasm_plugin_config.json").write_text(
        json.dumps({"content_hash": "h1", "policy_bundle": json.dumps({"version": 7})}), encoding="utf-8")
    monkeypatch.setattr(config, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    app = FastAPI()
    app.include_router(bundle_route.router)
    app.dependency_overrides[get_current_identity] = lambda: Identity(
        tenant_id="global", user_id="envoy-wasm", claims={}, roles=[])
    return TestClient(app)


def test_the_bundle_carries_the_live_ai_guard(wasm_client, monkeypatch):
    pol = build_policy(stored=StoredPolicy(apps={"claude": {"fail_mode": "closed"}, "poe": {"mode": "allow"}}))

    async def _cur():
        return pol

    monkeypatch.setattr(policy_store, "current_policy", _cur)
    r = wasm_client.get("/edge-policy/bundle")
    assert r.status_code == 200
    body = r.json()
    assert body["version"] == 7
    ids = {a["id"]: a for a in body["ai_guard"]["apps"]}
    assert body["ai_guard"]["enabled"] is True and ids["claude"]["fail_mode"] == "closed" and "poe" not in ids


def test_a_policy_store_failure_leaves_ai_guard_out(wasm_client, monkeypatch, caplog):
    async def _down():
        raise StoreUnreadable("down")

    monkeypatch.setattr(policy_store, "current_policy", _down)
    r = wasm_client.get("/edge-policy/bundle")
    assert r.status_code == 200 and "ai_guard" not in r.json()
    assert sum("ai_guard left out" in m for m in caplog.messages) == 1


def test_a_closed_gate_sends_the_guard_off(wasm_client, monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: False)
    g = wasm_client.get("/edge-policy/bundle").json()["ai_guard"]
    assert g == {"enabled": False, "workers": 2, "apps": []}


def test_the_bundle_never_carries_the_drill_key(wasm_client, monkeypatch, caplog):
    """Plan 5 Task 9: AI_DRILL_KEY stays in the static Wasm config; the 60 s refresh never carries it."""
    key = "0f" * 32                                          # test value, never a real key
    monkeypatch.setenv("AI_DRILL_KEY", key)
    monkeypatch.setattr(config, "AI_DRILL_KEY", key, raising=False)
    pol = build_policy(stored=StoredPolicy(apps={"claude": {"fail_mode": "closed"}}))

    async def _cur():
        return pol

    monkeypatch.setattr(policy_store, "current_policy", _cur)
    with caplog.at_level("DEBUG"):
        r = wasm_client.get("/edge-policy/bundle")
    assert r.status_code == 200
    assert r.json()["ai_guard"]["enabled"] is True and "drill_key" not in r.json()["ai_guard"]
    assert key not in r.text and "drill_key" not in r.text
    assert not any(key in m for m in caplog.messages)
