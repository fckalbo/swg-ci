"""HTTP /classify branches: blocklist, whitelist, overrides, cache, edge triage, errors."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from sidecar import circuit_breaker
from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config
from sidecar.app import main as app_main
from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.app.policy.repository import PolicyRedisBatch
from sidecar.tests.conftest import FakeRedis


def _identity():
    return auth_mod.Identity(tenant_id="global", user_id="tester", claims={}, roles=[])


def _mock_policy_batch(
    monkeypatch: pytest.MonkeyPatch,
    *,
    blocklisted: bool | object = False,
    whitelisted: bool | object = False,
    override: str | None | object = None,
) -> None:
    """Patch batched Redis policy load used by PolicyService.evaluate_preamble."""

    async def _load(
        url: str, *, tenant_id=None, include_whitelist=True, redis_errors=None
    ) -> PolicyRedisBatch:
        return PolicyRedisBatch(
            domain_blocklisted=blocklisted,
            domain_whitelisted=whitelisted,
            override=override,
        )

    monkeypatch.setattr("sidecar.app.policy.repository.PolicyRedisBatch.load", _load)


def _mock_off_network_ml(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent classify tests from resolving Triton/Milvus/SentenceTransformer on the host."""
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=0.1))
    monkeypatch.setattr(classifier, "slow_path_milvus_only", AsyncMock(return_value=0.0))
    monkeypatch.setattr(classifier, "slow_path_full_parallel", AsyncMock(return_value=(0.0, 0.0)))
    monkeypatch.setattr(classifier, "fetch_page_text", AsyncMock(return_value=""))
    monkeypatch.setattr(classifier, "milvus_insert_async", AsyncMock())
    monkeypatch.setattr(classifier, "milvus_search_async", AsyncMock(return_value=0.0))


def _patch_lifespan(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import jwt_tokens as jwt_tokens_mod
    from sidecar.tests.conftest import (
        RSA_PRIVATE_KEY_PATH,
        RSA_PUBLIC_KEY_PATH,
        patch_local_policy_lifespan,
    )

    patch_local_policy_lifespan(monkeypatch)
    monkeypatch.setattr(config, "JWT_PRIVATE_KEY_PATH", str(RSA_PRIVATE_KEY_PATH))
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(RSA_PUBLIC_KEY_PATH))
    jwt_tokens_mod._load_jwt_private_key.cache_clear()
    auth_mod._read_jwt_public_pem.cache_clear()
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock())
    monkeypatch.setattr(app_main.database, "init_mongo", AsyncMock())
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "ensure_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(app_main, "seed_data_if_empty", AsyncMock())
    monkeypatch.setattr(app_main.database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(app_main.database, "acquire_background_leader_lock", AsyncMock(return_value=False))
    # classify passes database.redis_client.get into _redis_call; client must not be None.
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    _mock_off_network_ml(monkeypatch)


@pytest.fixture(autouse=True)
def _clear_override():
    yield
    app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


async def _override_identity(request: Request):
    return _identity()


def test_classify_malformed_json_body(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify malformed json body."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    with TestClient(app_main.app) as client:
        r = client.post("/classify", content=b"not-json", headers={"Content-Type": "application/json"})
    assert r.status_code == 400
    assert "Invalid JSON" in r.json()["detail"]


def test_classify_connect_tunnel(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify connect tunnel."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    with TestClient(app_main.app) as client:
        r = client.post(
            "/classify",
            json={"url": "https://x.com", "method": "CONNECT"},
        )
    assert r.json()["reason"] == "connect_tunnel"


def test_classify_ja3_block(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    """Verify classify ja3 block."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    ja3 = next(iter(classifier.THREAT_INTEL_JA3_SET))
    _mock_policy_batch(monkeypatch)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post(
            "/classify",
            json={"url": "https://evil.com", "method": "GET", "ja3_hash": ja3},
        )
    assert r.json()["verdict"] == "block"
    assert r.json().get("reason") == "malicious_ja3"


def test_classify_blocklisted(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    """Verify classify blocklisted."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch, blocklisted=True)
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://bad.com", "method": "GET"})
    body = r.json()
    assert body["verdict"] == "block"
    assert "block_html" in body and body["block_html"]
    assert "https://bad.com" in body["block_html"]
    assert "Submit appeal" in body["block_html"]


def test_classify_redis_circuit_on_blocklist(monkeypatch: pytest.MonkeyPatch) -> None:
    """Redis circuit open on the blocklist and no usable local copy → degraded-blocklist response."""
    from sidecar.app import blocklist_local

    _patch_lifespan(monkeypatch)
    # Deterministic: do not depend on whatever an earlier test left in the module-level local copy.
    monkeypatch.setattr(blocklist_local, "ensure_tenant_loaded", AsyncMock())
    monkeypatch.setattr(blocklist_local, "requires_live_redis", lambda _t: True)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(
        monkeypatch,
        blocklisted=circuit_breaker.CIRCUIT_OPEN,
        whitelisted=circuit_breaker.CIRCUIT_OPEN,
    )
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://z.com", "method": "GET"})
    assert r.status_code == 200
    assert r.json().get("reason") == "redis_degraded_blocklist"


def test_classify_whitelisted(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify whitelisted."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch, whitelisted=True)
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://good.com", "method": "GET"})
    assert r.json()["verdict"] == "allow"
    assert r.headers.get("x-policy-hit-type") == "whitelist"


@pytest.mark.parametrize("override_val", ["allow", "block"])
def test_classify_override(monkeypatch: pytest.MonkeyPatch, override_val: str) -> None:
    """Verify classify override."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch, override=override_val)
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://o.com", "method": "GET"})
    body = r.json()
    assert body.get("override") is True
    assert body["verdict"] in ("allow", "block")


def test_classify_cache_allow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify cache allow."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)

    async def rc(func, *args, **kwargs):
        if getattr(func, "__name__", "") == "get":
            return "0:0.1"
        if getattr(func, "__name__", "") == "setex":
            return True
        return None

    monkeypatch.setattr(classifier, "_redis_call", rc)
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://cached.com", "method": "GET"})
    assert r.json()["verdict"] == "allow"


def test_classify_cache_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify cache block."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)

    async def rc(func, *args, **kwargs):
        if getattr(func, "__name__", "") == "get":
            return "0:0.999"
        if getattr(func, "__name__", "") == "setex":
            return True
        return None

    monkeypatch.setattr(classifier, "_redis_call", rc)
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://cached-bad.com", "method": "GET"})
    # D14: the score cache holds AI scores only → warning page, never a shared block.
    body = r.json()
    assert body["verdict"] == "warn"
    assert body["cacheable"] is False
    assert "Continue anyway" in body["block_html"]
    assert r.headers.get("X-Policy-Hit-Type") == "cache_warn"


def test_classify_cache_block_when_ai_only_action_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """AI_ONLY_ACTION=block keeps the old hard block for cached AI scores."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)
    monkeypatch.setattr(config, "AI_ONLY_ACTION", "block")

    async def rc(func, *args, **kwargs):
        if getattr(func, "__name__", "") == "get":
            return "0:0.999"
        return None

    monkeypatch.setattr(classifier, "_redis_call", rc)
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://cached-bad.com", "method": "GET"})
    assert r.json()["verdict"] == "block"


def test_classify_edge_direct_allow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify edge direct allow."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=0.1))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://low.com", "method": "GET"})
    assert r.json()["verdict"] == "allow"


def test_classify_edge_direct_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify edge direct block."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=0.999))
    monkeypatch.setattr(classifier, "fetch_page_text", AsyncMock(return_value=""))
    monkeypatch.setattr(classifier, "milvus_insert_async", AsyncMock())
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://high.com", "method": "GET"})
    body = r.json()
    assert body["verdict"] == "warn"  # D14: AI-only suspicion
    assert body["reason"] == "ai_suspicion"
    assert 'name="action" value="proceed"' in body["block_html"]


def test_classify_milvus_only_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify milvus only path."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(config, "HEAVY_AI_IN_DECISION", False)
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=0.994))
    monkeypatch.setattr(classifier, "slow_path_milvus_only", AsyncMock(return_value=0.25))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://mid.com", "method": "GET"})
    assert r.json()["verdict"] == "allow"


def test_classify_full_parallel_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify full parallel path."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(config, "HEAVY_AI_IN_DECISION", True)
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=0.994))
    monkeypatch.setattr(classifier, "slow_path_full_parallel", AsyncMock(return_value=(0.25, 0.2)))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://par.com", "method": "GET"})
    assert r.json()["verdict"] == "allow"


def test_classify_rbi_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify rbi redirect."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)
    monkeypatch.setattr(config, "HEAVY_AI_IN_DECISION", True)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=0.994))
    monkeypatch.setattr(classifier, "slow_path_full_parallel", AsyncMock(return_value=(0.994, 0.5)))
    monkeypatch.setattr(classifier, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_service,
        "begin_saas_rbi_launch",
        AsyncMock(
            return_value={
                "status": "preparing",
                "redirect_url": "https://hop/s",
                "connect_url": "https://hop/s",
                "preparing_html": "<html>Preparing</html>",
            }
        ),
    )
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://rbi.com", "method": "GET"})
    body = r.json()
    assert body["verdict"] == "rbi"
    assert "redirect_url" in body


def test_classify_pilot_demo_rbi_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    """PILOT_DEMO_RBI marker returns rbi without Triton (lab Grafana demos)."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    monkeypatch.setattr(config, "PILOT_DEMO_RBI", True)
    monkeypatch.setattr(config, "PILOT_DEMO_RBI_MARKER", "__swg_pilot_demo_rbi__")
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post(
            "/classify",
            json={"url": "https://__swg_pilot_demo_rbi__/demo", "method": "GET"},
        )
    body = r.json()
    assert body["verdict"] == "rbi"
    assert body["score"] == 0.55
    assert body.get("reason") == "pilot_demo_rbi"


def test_classify_pipeline_generic_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify pipeline generic error."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(side_effect=RuntimeError("boom")))
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://err.com", "method": "GET"})
    assert r.status_code == 200
    assert r.json().get("reason") == "classify_pipeline_error"


def test_get_override_redis_error_in_classify(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify continues when policy batch has no override (legacy get_override path removed)."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=0.1))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "https://ov.com", "method": "GET"})
    assert r.status_code == 200
    assert r.json()["verdict"] == "allow"


def test_classify_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify classify per-user Redis rate limit returns 429."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    monkeypatch.setattr(config, "CLASSIFY_RATE_LIMIT_RPS", 2)
    _mock_policy_batch(monkeypatch, whitelisted=True)
    with TestClient(app_main.app) as client:
        assert client.post("/classify", json={"url": "https://a.com", "method": "GET"}).status_code == 200
        assert client.post("/classify", json={"url": "https://b.com", "method": "GET"}).status_code == 200
        r = client.post("/classify", json={"url": "https://c.com", "method": "GET"})
    assert r.status_code == 429
    assert "rate limit" in r.json()["detail"].lower()
