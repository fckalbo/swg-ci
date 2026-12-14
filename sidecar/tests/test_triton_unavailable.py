"""Triton outage → per-tenant degraded verdict, never a synthetic score (doc 11 §10 / plan S3)."""

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import classifier_ml
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.tests.test_resilience import _patch_resilience_lifespan, _resilience_identity


def _resp(status: int, body: dict | None = None):
    r = MagicMock()
    r.status_code = status
    r.json = MagicMock(return_value=body or {})

    async def _aclose():
        return None

    r.aclose = _aclose
    return r


class _Client:
    """Counts posts; raises or returns according to ``mode``."""

    def __init__(self, mode: str = "connect_error"):
        self.mode = mode
        self.posts = 0

    async def post(self, url, json=None, **_kw):
        self.posts += 1
        if self.mode == "connect_error":
            raise httpx.ConnectError("refused", request=MagicMock())
        if self.mode == "http_503":
            return _resp(503, {"error": "model not ready"})
        return _resp(200, {"outputs": [{"data": [0.12]}]})


@pytest.fixture(autouse=True)
def _fresh_breaker(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(classifier_ml, "_triton_breaker", classifier_ml._TritonBreaker())
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)


@pytest.mark.asyncio
async def test_connect_error_raises_unavailable_not_soft_score(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier, "http_client", _Client("connect_error"))
    with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
        await classifier.call_triton("http://z.example", classifier.TRITON_URL_EDGE)
    assert exc.value.reason == "unreachable"
    # Existing timeout handlers catch it too.
    assert isinstance(exc.value, classifier_ml.TritonTimeoutError)


@pytest.mark.asyncio
async def test_http_5xx_raises_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier, "http_client", _Client("http_503"))
    with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
        await classifier.call_triton("http://z.example", classifier.TRITON_URL_EDGE)
    assert exc.value.reason == "http_503"


@pytest.mark.asyncio
async def test_breaker_opens_then_half_opens(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TRITON_BREAKER_FAILURES", 3)
    monkeypatch.setattr(config_mod, "TRITON_BREAKER_OPEN_SECONDS", 10.0)
    now = [1000.0]
    monkeypatch.setattr(classifier_ml.time, "monotonic", lambda: now[0])
    client = _Client("connect_error")
    monkeypatch.setattr(classifier, "http_client", client)

    for _ in range(3):
        with pytest.raises(classifier_ml.TritonUnavailableError):
            await classifier.call_triton("http://z.example", classifier.TRITON_URL_EDGE)
    assert client.posts == 3

    # Open: fail fast, no HTTP call.
    with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
        await classifier.call_triton("http://z.example", classifier.TRITON_URL_EDGE)
    assert exc.value.reason == "circuit_open"
    assert client.posts == 3

    # After the cool-down one trial call goes through; success closes the breaker.
    now[0] += 11
    client.mode = "ok"
    assert await classifier.call_triton("http://z.example", classifier.TRITON_URL_EDGE) == 0.12
    assert client.posts == 4
    assert classifier_ml._triton_breaker.failures == 0


@pytest.mark.asyncio
async def test_half_open_failure_reopens_immediately(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TRITON_BREAKER_FAILURES", 2)
    monkeypatch.setattr(config_mod, "TRITON_BREAKER_OPEN_SECONDS", 10.0)
    now = [1000.0]
    monkeypatch.setattr(classifier_ml.time, "monotonic", lambda: now[0])
    client = _Client("connect_error")
    monkeypatch.setattr(classifier, "http_client", client)
    for _ in range(2):
        with pytest.raises(classifier_ml.TritonUnavailableError):
            await classifier.call_triton("http://z.example", classifier.TRITON_URL_EDGE)
    now[0] += 11
    with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
        await classifier.call_triton("http://z.example", classifier.TRITON_URL_EDGE)
    assert exc.value.reason == "unreachable"
    with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
        await classifier.call_triton("http://z.example", classifier.TRITON_URL_EDGE)
    assert exc.value.reason == "circuit_open"


def _classify_with_unavailable_triton(monkeypatch: pytest.MonkeyPatch, *, fail_open: bool):
    async def mock_call_triton(*_a, **_k):
        raise classifier_ml.TritonUnavailableError("unreachable")

    _patch_resilience_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "FAIL_OPEN", fail_open)
    monkeypatch.setattr(config_mod, "fail_open_on_degraded", lambda **_k: fail_open)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", mock_call_triton)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _resilience_identity
    try:
        with TestClient(app_main.app) as client:
            return client.post("/classify", json={"url": "http://unknown.example", "method": "GET"})
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


def test_classify_unavailable_fail_closed_blocks_with_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    response = _classify_with_unavailable_triton(monkeypatch, fail_open=False)
    assert response.status_code == 200
    payload = response.json()
    assert payload["verdict"] == "block"
    assert payload.get("fail_closed") is True
    assert payload["reason"] == "triton_unavailable"
    assert payload.get("triton_unavailable") is True
    assert payload.get("triton_reason") == "unreachable"
    assert response.headers.get("x-swg-degraded") == "triton_unavailable"


def test_classify_unavailable_fail_open_allows_explicitly(monkeypatch: pytest.MonkeyPatch) -> None:
    response = _classify_with_unavailable_triton(monkeypatch, fail_open=True)
    assert response.status_code == 200
    payload = response.json()
    assert payload["verdict"] == "allow"
    assert payload["verdict"] != "rbi"  # outages never route to the (capacity-limited) remote browser
    assert payload.get("triton_unavailable") is True
    assert response.headers.get("x-swg-degraded") == "triton_unavailable"
