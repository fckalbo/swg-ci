"""Wasm shadow compare headers and mismatch metric (H5-17)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import classifier_metrics as metrics_mod
from sidecar.app import main as app_main
from sidecar.app.classifier_routes import _record_wasm_shadow_compare


async def _identity(_request: Request) -> auth_mod.Identity:
    return auth_mod.Identity(tenant_id="global", user_id="tester", claims={}, roles=[])


def test_record_wasm_shadow_compare_increments_metric() -> None:
    """Sidecar increments mismatch counter when Wasm shadow headers disagree."""
    before = metrics_mod.swg_wasm_shadow_mismatch_total.labels(
        local_verdict="block", sidecar_verdict="allow"
    )._value.get()

    scope = {
        "type": "http",
        "headers": [
            (b"x-wasm-shadow-compare", b"1"),
            (b"x-wasm-local-verdict", b"block"),
        ],
    }
    req = Request(scope)
    _record_wasm_shadow_compare(req, {"verdict": "allow", "score": 0.0})

    after = metrics_mod.swg_wasm_shadow_mismatch_total.labels(
        local_verdict="block", sidecar_verdict="allow"
    )._value.get()
    assert after == before + 1


def test_classify_with_shadow_headers_increments_on_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    """POST /classify with shadow headers records mismatch when policy returns allow."""
    from sidecar.tests.conftest import patch_local_policy_lifespan

    patch_local_policy_lifespan(monkeypatch)
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock())
    monkeypatch.setattr(app_main.database, "init_mongo", AsyncMock())
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(app_main, "seed_data_if_empty", AsyncMock())
    monkeypatch.setattr(app_main.database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(app_main.database, "acquire_background_leader_lock", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=True))

    before = metrics_mod.swg_wasm_shadow_mismatch_total.labels(
        local_verdict="block", sidecar_verdict="allow"
    )._value.get()

    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _identity
    try:
        with TestClient(app_main.app) as client:
            r = client.post(
                "/classify",
                json={"url": "https://example.com/", "method": "GET"},
                headers={
                    "X-Wasm-Shadow-Compare": "1",
                    "X-Wasm-Local-Verdict": "block",
                },
            )
        assert r.status_code == 200
        assert r.json()["verdict"] == "allow"
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)

    after = metrics_mod.swg_wasm_shadow_mismatch_total.labels(
        local_verdict="block", sidecar_verdict="allow"
    )._value.get()
    assert after == before + 1
