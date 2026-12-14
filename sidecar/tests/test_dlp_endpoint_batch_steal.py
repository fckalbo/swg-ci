"""Phase B incremental steal: pilot /dlp/events → dlp-engine with local fallback."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from sidecar.app.licensing.schema import Feature
from sidecar.app.pilot import dlp_routes as routes


def _ctx(*, enforce: bool = True):
    features = [
        Feature.DLP_ENDPOINT_VISIBILITY.value,
        Feature.DLP_SCANNING.value,
    ]
    if enforce:
        features.append(Feature.DLP_ENDPOINT_ENFORCE.value)
    payload = SimpleNamespace(enabled_features=features)

    def has_feature(feature):
        name = feature.value if hasattr(feature, "value") else str(feature)
        return name in features

    return SimpleNamespace(has_feature=has_feature, payload=payload)


@pytest.mark.asyncio
async def test_events_local_when_engine_off(monkeypatch):
    monkeypatch.setattr(routes, "engine_enabled", lambda: False)
    local = AsyncMock(return_value={"accepted": 1, "decisions": [{"decide_source": "local"}]})
    monkeypatch.setattr(routes, "_local_decide_endpoint_batch", local)
    monkeypatch.setattr(routes, "resolve_license_context", AsyncMock(return_value=_ctx()))
    monkeypatch.setattr(routes, "get_active_lic_id", AsyncMock(return_value="lic"))

    body = routes.EndpointDlpBatch(
        events=[routes.EndpointDlpEvent(path="C:\\a.txt", correlation_id="corr-local-01")]
    )
    out = await routes.pilot_dlp_events(body, {"tenant_id": "global", "device_id": "dev1"})  # type: ignore[arg-type]
    local.assert_awaited_once()
    assert out["decisions"][0]["decide_source"] == "local"


@pytest.mark.asyncio
async def test_events_uses_engine_when_ok(monkeypatch):
    monkeypatch.setattr(routes, "engine_enabled", lambda: True)
    monkeypatch.setattr(
        routes,
        "engine_decide_endpoint_batch",
        AsyncMock(
            return_value={
                "accepted": 1,
                "decisions": [
                    {
                        "correlation_id": "corr-eng-01",
                        "verdict": "block",
                        "policy_action": "block",
                        "sensitivity_class": "Confidential",
                    }
                ],
            }
        ),
    )
    settle = AsyncMock(return_value={"accepted": 1, "decisions": [{"decide_source": "engine"}]})
    monkeypatch.setattr(routes, "_settle_from_engine_decisions", settle)
    monkeypatch.setattr(routes, "_local_decide_endpoint_batch", AsyncMock())
    monkeypatch.setattr(routes, "resolve_license_context", AsyncMock(return_value=_ctx()))
    monkeypatch.setattr(routes, "get_active_lic_id", AsyncMock(return_value="lic"))

    body = routes.EndpointDlpBatch(
        events=[routes.EndpointDlpEvent(path="/tmp/a", correlation_id="corr-eng-01")]
    )
    out = await routes.pilot_dlp_events(body, {"tenant_id": "global", "device_id": "d"})  # type: ignore[arg-type]
    settle.assert_awaited_once()
    routes._local_decide_endpoint_batch.assert_not_awaited()
    assert out["decisions"][0]["decide_source"] == "engine"


@pytest.mark.asyncio
async def test_events_fallback_when_engine_down(monkeypatch):
    monkeypatch.setattr(routes, "engine_enabled", lambda: True)
    monkeypatch.setattr(routes, "engine_decide_endpoint_batch", AsyncMock(return_value=None))
    local = AsyncMock(return_value={"accepted": 1, "decisions": [{"decide_source": "local_fallback"}]})
    monkeypatch.setattr(routes, "_local_decide_endpoint_batch", local)
    monkeypatch.setattr(routes, "resolve_license_context", AsyncMock(return_value=_ctx()))
    monkeypatch.setattr(routes, "get_active_lic_id", AsyncMock(return_value="lic"))

    body = routes.EndpointDlpBatch(
        events=[routes.EndpointDlpEvent(path="/tmp/a", correlation_id="corr-fb-01")]
    )
    out = await routes.pilot_dlp_events(body, {"tenant_id": "global", "device_id": "d"})  # type: ignore[arg-type]
    local.assert_awaited_once()
    assert local.await_args.kwargs.get("decide_source") == "local_fallback"
    assert out["decisions"][0]["decide_source"] == "local_fallback"
