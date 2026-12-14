"""Tests for resilience."""

import httpx
import pytest
import redis
from fastapi import Request
from fastapi.testclient import TestClient
from httpx import AsyncClient, ConnectError
from unittest.mock import AsyncMock

from sidecar.app import main as app_main
from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.circuit_breaker import CIRCUIT_OPEN, RedisCircuitBreaker


async def _resilience_identity(request: Request) -> auth_mod.Identity:
    """Bypass JWT verification; resilience tests only exercise downstream paths."""
    return auth_mod.Identity(tenant_id="global", user_id="tester", claims={})


def _patch_resilience_lifespan(monkeypatch):
    from sidecar.tests.conftest import patch_empty_policy_batch, patch_local_policy_lifespan

    patch_local_policy_lifespan(monkeypatch)
    patch_empty_policy_batch(monkeypatch)
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock())
    monkeypatch.setattr(app_main.database, "init_mongo", AsyncMock())
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(app_main, "seed_data_if_empty", AsyncMock())
    monkeypatch.setattr(app_main.database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(app_main.database, "acquire_background_leader_lock", AsyncMock(return_value=False))


def test_triton_timeout_fails_open(monkeypatch):
    """With FAIL_OPEN=true set explicitly (default is closed, N-06), a Triton timeout allows."""
    async def mock_call_triton(*args, **kwargs):
        classifier.swg_triton_timeout_total.inc()
        raise classifier.TritonTimeoutError()

    _patch_resilience_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "FAIL_OPEN", True)
    monkeypatch.setattr(config_mod, "FAIL_OPEN_DEGRADED", True)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", mock_call_triton)

    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _resilience_identity
    try:
        before = classifier.swg_triton_timeout_total._value.get()
        with TestClient(app_main.app) as client:
            response = client.post(
                "/classify",
                json={"url": "http://example.com", "method": "GET"},
            )

        assert response.status_code == 200
        payload = response.json()
        assert payload["verdict"] == "allow"
        assert payload["score"] == 0.0
        assert payload["triton_timeout"] is True
        assert classifier.swg_triton_timeout_total._value.get() == before + 1
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


def test_triton_timeout_fail_closed(monkeypatch):
    """When FAIL_OPEN=false, Triton timeout returns block verdict."""
    async def mock_call_triton(*args, **kwargs):
        classifier.swg_triton_timeout_total.inc()
        raise classifier.TritonTimeoutError()

    _patch_resilience_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "FAIL_OPEN", False)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", mock_call_triton)

    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _resilience_identity
    try:
        with TestClient(app_main.app) as client:
            response = client.post(
                "/classify",
                json={"url": "http://example.com", "method": "GET"},
            )

        assert response.status_code == 200
        payload = response.json()
        assert payload["verdict"] == "block"
        assert payload.get("fail_closed") is True
        assert payload["reason"] == "triton_timeout"
        assert payload.get("triton_timeout") is True
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


def test_rbi_unreachable_blocks(monkeypatch):
    """Goblin hop unreachable on an RBI verdict never silently allows (rbi_isolation_unavailable).

    The classify API answers 200; the RBI score is AI-only, so with D14 (default ``AI_ONLY_ACTION=warn``)
    the user gets the warning page; with ``AI_ONLY_ACTION=block`` it stays a block.
    """
    monkeypatch.setattr(config_mod, "HEAVY_AI_IN_DECISION", True)  # grey-band RBI comes from full_parallel
    from sidecar.app import jwt_tokens
    from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH

    # The RBI path mints a JWT; use the test key instead of relying on CI having copied one in place.
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(RSA_PRIVATE_KEY_PATH))
    jwt_tokens._load_jwt_private_key.cache_clear()
    class MockAsyncClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def head(self, url):
            raise ConnectError("Goblin hop unreachable")

    _patch_resilience_lifespan(monkeypatch)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=0.994))
    monkeypatch.setattr(classifier, "slow_path_full_parallel", AsyncMock(return_value=(0.994, 0.5)))
    monkeypatch.setattr(httpx, "AsyncClient", MockAsyncClient)

    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _resilience_identity
    unreachable_before = classifier.swg_rbi_unreachable_total._value.get()
    try:
        with TestClient(app_main.app) as client:
            response = client.post(
                "/classify",
                json={"url": "http://example.com", "method": "GET"},
            )

        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] == "warn"
        assert body["reason"] == "rbi_isolation_unavailable"
        assert "Continue anyway" in body["block_html"]
        assert classifier.swg_rbi_unreachable_total._value.get() == unreachable_before + 1
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


@pytest.mark.asyncio
async def test_redis_circuit_breaker_transitions(monkeypatch):
    """Verify redis circuit breaker transitions."""
    from sidecar import circuit_breaker as cb_module

    now = [1000.0]

    def fake_monotonic():
        return now[0]

    monkeypatch.setattr(cb_module.time, "monotonic", fake_monotonic)
    breaker = RedisCircuitBreaker()

    async def failing_call():
        raise redis.exceptions.ConnectionError("connection failure")

    async def successful_call():
        return "ok"

    with pytest.raises(redis.exceptions.ConnectionError):
        await breaker.call(failing_call)
    for _ in range(breaker.FAILURE_THRESHOLD - 2):
        now[0] += 1
        with pytest.raises(redis.exceptions.ConnectionError):
            await breaker.call(failing_call)
    now[0] += 1
    result = await breaker.call(failing_call)
    assert result is CIRCUIT_OPEN
    assert breaker.state == breaker.OPEN

    now[0] += 1
    result = await breaker.call(failing_call)
    assert result is CIRCUIT_OPEN
    assert breaker.state == breaker.OPEN

    now[0] += breaker.OPEN_DURATION_SECONDS + 1
    result = await breaker.call(successful_call)
    assert result == "ok"
    assert breaker.state == breaker.CLOSED
