"""W2-D: coalesce_classify receives requester + tenant_id + fast key (W2-C carry)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app.auth import Identity
from sidecar.app.classify_inflight import ClassifyRequester, classify_dedup_key


def test_fast_path_dedup_key_differs():
    a = classify_dedup_key(tenant_id="global", url="https://h.example/", method="GET", channel="web", fast=False)
    b = classify_dedup_key(tenant_id="global", url="https://h.example/", method="GET", channel="web", fast=True)
    assert a != b
    assert ":fast" in b


@pytest.mark.asyncio
async def test_execute_classify_passes_requester_and_tenant(monkeypatch):
    from fastapi import BackgroundTasks
    from sidecar.app import classifier_routes
    from sidecar.app.models import ClassifyRequest

    captured = {}

    async def fake_coalesce(key, fn, *, materialize=None, requester=None, tenant_id=None):
        captured["key"] = key
        captured["requester"] = requester
        captured["tenant_id"] = tenant_id
        return {"verdict": "allow", "score": 0.1, "decided_by": "default_allow", "ai_used": False}

    monkeypatch.setattr(classifier_routes, "coalesce_classify", fake_coalesce)
    monkeypatch.setattr(classifier_routes, "enforce_appliance_configured", AsyncMock())
    monkeypatch.setattr(
        classifier_routes,
        "bind_classify_source",
        AsyncMock(return_value=("u", MagicMock())),
    )
    monkeypatch.setattr(classifier_routes, "_schedule_coalesced_activity", lambda **k: None)
    monkeypatch.setattr(classifier_routes, "_with_warn_page", lambda result, **k: result)
    monkeypatch.setattr(classifier_routes.config, "AI_ONLY_ACTION", "block")
    monkeypatch.setattr(classifier_routes.config, "SWG_ML_DISABLED", False)
    monkeypatch.setattr(classifier_routes.config, "LOG_CLASSIFY_TIMING", False)

    req = MagicMock()
    req.headers = {}
    identity = Identity(user_id="envoy-wasm", tenant_id="acme", claims={}, roles=[])
    body = ClassifyRequest(url="https://example.com/", method="GET", channel="web")
    out = await classifier_routes._execute_classify(
        request=req,
        background_tasks=BackgroundTasks(),
        identity=identity,
        classify_request=body,
        skip_ml=False,
        route="/classify",
    )
    assert out["verdict"] == "allow"
    assert captured["tenant_id"] == "acme"
    assert isinstance(captured["requester"], ClassifyRequester)
    assert captured["requester"].url == "https://example.com/"
