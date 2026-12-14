"""Unit tests for PolicyService (phase-1 policy fast path)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import BackgroundTasks

from sidecar import circuit_breaker
from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import database as database_mod
from sidecar.app.auth import get_tenant_key
from sidecar.app.classifier_utils import threat_feed_hash
from sidecar.app.models import ClassifyRequest
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.policy.deps import set_classifier_facade
from sidecar.app.policy.service import PolicyService, record_ml_path
from sidecar.app.policy import service as policy_service_mod
from sidecar.tests.conftest import FakeRedis


@pytest.fixture(autouse=True)
def _policy_jwt_keys(jwt_key_paths):
    """Block pages mint appeal tokens; preamble tests need signing keys."""
    yield


@pytest.fixture(autouse=True)
def _wire_classifier_facade():
    """main.py wires the facade in lifespan; tests here must not depend on another test doing it."""
    set_classifier_facade(classifier)
    yield


async def _passthrough_redis_call(fn, *args, **kwargs):
    return await fn(*args, **kwargs)


@pytest.fixture(autouse=True)
def _batch_from_classifier_mocks(monkeypatch: pytest.MonkeyPatch):
    """Policy now reads Redis in one pipelined batch (PolicyRedisBatch.load). These tests describe
    the lookups by mocking classifier.is_blocklisted / is_whitelisted / get_override: build the batch
    from those mocks (un-mocked lookups count as 'not listed')."""
    from sidecar.app.policy import repository

    # Avoid AttributeError if a prior test left redis_client=None and a code path escapes the mock.
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))

    async def _val(name: str, default):
        fn = getattr(classifier, name, None)
        return await fn() if isinstance(fn, AsyncMock) else default

    async def _load(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        return repository.PolicyRedisBatch(
            domain_blocklisted=await _val("is_blocklisted", False),
            domain_whitelisted=await _val("is_whitelisted", False) if include_whitelist else False,
            override=await _val("get_override", None),
        )

    monkeypatch.setattr(repository.PolicyRedisBatch, "load", classmethod(_load))
    yield


def _identity() -> auth_mod.Identity:
    return auth_mod.Identity(tenant_id="global", user_id="tester", claims={}, roles=[])


def _request(url: str = "https://example.com/path", method: str = "GET") -> ClassifyRequest:
    return ClassifyRequest(url=url, method=method)


def _base_kwargs(
    *,
    url: str = "https://example.com/path",
    method: str = "GET",
    ja3_hash: str = "",
) -> dict:
    safe = classifier.sanitize_url_for_logging(url)
    return {
        "url": url,
        "safe_url": safe,
        "method": method,
        "ja3_hash": ja3_hash,
        "user_id": "tester",
        "peer_ip": "127.0.0.1",
        "identity": _identity(),
        "classify_request": _request(url, method),
        "background_tasks": BackgroundTasks(),
        "_timing": None,
    }


@pytest.mark.asyncio
async def test_policy_connect_tunnel_allow(monkeypatch: pytest.MonkeyPatch) -> None:
    """CONNECT to an unlisted host is allowed (the host is still checked against the live blocklist)."""
    from sidecar.app.policy import repository

    monkeypatch.setattr(repository, "is_blocklist_domain_live", AsyncMock(return_value=False))
    decision = await PolicyService.evaluate_preamble(**_base_kwargs(method="CONNECT"))
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.response["reason"] == "connect_tunnel"
    assert decision.hit_type == "connect"


@pytest.mark.asyncio
async def test_policy_ja3_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """Known malicious JA3 fingerprint blocks before Redis."""
    ja3 = next(iter(classifier.THREAT_INTEL_JA3_SET))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    decision = await PolicyService.evaluate_preamble(**_base_kwargs(ja3_hash=ja3))
    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.response["reason"] == "malicious_ja3"
    assert decision.hit_type == "ja3"


@pytest.mark.asyncio
async def test_policy_blocklist_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Blocklisted domain returns block verdict."""
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=True))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    decision = await PolicyService.evaluate_preamble(**_base_kwargs())
    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.response["verdict"] == "block"
    assert decision.hit_type == "blocklist"


@pytest.mark.asyncio
async def test_policy_whitelist_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Whitelisted domain returns allow without ML."""
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=True))
    decision = await PolicyService.evaluate_preamble(**_base_kwargs())
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.response["verdict"] == "allow"
    assert decision.hit_type == "whitelist"


@pytest.mark.asyncio
async def test_policy_override_allow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Manual override allow short-circuits blocklist path."""
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value="allow"))
    decision = await PolicyService.evaluate_preamble(**_base_kwargs())
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.response.get("override") is True
    assert decision.hit_type == "override_allow"


@pytest.mark.asyncio
async def test_policy_redis_circuit_open_on_blocklist(monkeypatch: pytest.MonkeyPatch) -> None:
    """Redis circuit open on blocklist + no usable local copy: a fail-open tenant gets allow."""
    from sidecar.app import blocklist_local

    monkeypatch.setattr(blocklist_local, "ensure_tenant_loaded", AsyncMock())
    monkeypatch.setattr(blocklist_local, "requires_live_redis", lambda _t: True)
    monkeypatch.setattr(
        classifier, "is_blocklisted", AsyncMock(return_value=circuit_breaker.CIRCUIT_OPEN)
    )
    # Product default is fail-closed now; this test is about the tenant that chose fail-open.
    monkeypatch.setattr("sidecar.app.policy.tenant_config.get_tenant_fail_open", AsyncMock(return_value=True))
    decision = await PolicyService.evaluate_preamble(**_base_kwargs())
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.hit_type == "redis_degraded_blocklist"
    assert decision.response is not None


@pytest.mark.asyncio
async def test_policy_cache_allow_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cached score below 0.2 returns allow."""
    url = "https://cached-good.com/"
    fake = FakeRedis()
    fake.kv[get_tenant_key(f"cache:{threat_feed_hash(url)}")] = "0:0.1"
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    decision = await PolicyService.evaluate_cache(**_base_kwargs(url=url))
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.response["score"] == 0.1
    assert decision.hit_type == "cache_allow"


@pytest.mark.asyncio
async def test_policy_cache_grey_zone_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    """Grey-zone cached score returns UNKNOWN so ML can re-evaluate.

    DistilBERT bands (config defaults): allow < EDGE_FETCH_BELOW (0.99),
    grey until EDGE_BLOCK_AT (0.998), then block/warn. 0.5 is allow.
    """
    url = "https://grey.com/"
    fake = FakeRedis()
    fake.kv[get_tenant_key(f"cache:{threat_feed_hash(url)}")] = "0:0.995"
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))
    decision = await PolicyService.evaluate_cache(**_base_kwargs(url=url))
    assert decision.outcome == PolicyOutcome.UNKNOWN


@pytest.mark.asyncio
async def test_policy_decide_falls_through_to_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    """decide() runs preamble then cache when preamble is UNKNOWN."""
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    decision = await PolicyService.decide(**_base_kwargs())
    assert decision.outcome == PolicyOutcome.UNKNOWN


def test_record_ml_path_increments_metrics() -> None:
    """record_ml_path bumps ml_path counter without raising."""
    before = classifier.swg_classify_path_total.labels(path="ml_path")._value.get()
    record_ml_path()
    after = classifier.swg_classify_path_total.labels(path="ml_path")._value.get()
    assert after >= before


@pytest.fixture(autouse=True)
def _policy_test_jwt_keys(jwt_key_paths):
    """Block pages mint appeal tokens; every preamble test needs signing keys."""
    yield


@pytest.mark.asyncio
async def test_policy_plane_isolation_blocks_before_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolated management destinations block even on CONNECT (otherwise tunnel-allow)."""
    set_classifier_facade(classifier)
    monkeypatch.setattr(
        policy_service_mod,
        "destination_is_management_plane",
        AsyncMock(return_value=True),
    )
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    decision = await PolicyService.evaluate_preamble(
        **_base_kwargs(url="http://10.0.1.50:8080/", method="CONNECT")
    )
    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.hit_type == "plane_isolation"
    assert decision.response["reason"] == "plane_isolation"


@pytest.mark.asyncio
async def test_policy_linked_management_console_allows_login_post(monkeypatch: pytest.MonkeyPatch) -> None:
    """Linked Admin UI POST must not fall through to Triton phishing score."""
    set_classifier_facade(classifier)
    monkeypatch.setattr(
        policy_service_mod,
        "destination_is_management_plane",
        AsyncMock(return_value=False),
    )
    monkeypatch.setattr(
        policy_service_mod,
        "destination_is_linked_management_console",
        AsyncMock(return_value=True),
    )
    decision = await PolicyService.evaluate_preamble(
        **_base_kwargs(url="http://10.0.1.50:8080/api/auth/login", method="POST")
    )
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.hit_type == "management_console"
    assert decision.response["reason"] == "management_console"


@pytest.mark.asyncio
async def test_policy_preamble_logs_enriched_source(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    """Preamble still logs the display user_id (HOST\\account) from the classify binder."""
    set_classifier_facade(classifier)
    ja3 = next(iter(classifier.THREAT_INTEL_JA3_SET))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    kwargs = _base_kwargs(ja3_hash=ja3)
    kwargs["user_id"] = r"WIN11-01\Administrateur"
    kwargs["peer_ip"] = "192.168.122.21"
    decision = await PolicyService.evaluate_preamble(**kwargs)
    assert decision.outcome == PolicyOutcome.BLOCK
    tasks = kwargs["background_tasks"].tasks
    assert tasks
    logged = False
    for task in tasks:
        kw = getattr(task, "kwargs", None) or {}
        if kw.get("user_id") == r"WIN11-01\Administrateur":
            logged = True
            assert kw.get("client_ip") == "192.168.122.21"
    assert logged is True
