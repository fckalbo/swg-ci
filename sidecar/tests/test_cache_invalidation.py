"""Unit tests for policy cache invalidation (H2-5)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import database as database_mod
from sidecar.app.auth import get_tenant_key
from sidecar.app.classifier_utils import threat_feed_hash
from sidecar.app.models import ClassifyRequest
from sidecar.app.policy.cache_invalidation import (
    format_cached_score,
    invalidate_domain_cache_pattern,
    parse_cached_score,
)
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.policy.service import PolicyService
from sidecar.tests.conftest import FakeRedis


@pytest.fixture(autouse=True)
def _wire_classifier_facade():
    """main.py wires the facade in lifespan; don't depend on another test having done it."""
    from sidecar.app import classifier
    from sidecar.app.policy.deps import set_classifier_facade

    set_classifier_facade(classifier)
    yield


async def _passthrough_redis_call(fn, *args, **kwargs):
    return await fn(*args, **kwargs)


def _identity() -> auth_mod.Identity:
    return auth_mod.Identity(tenant_id="global", user_id="tester", claims={}, roles=[])


def _cache_kwargs(url: str = "https://cached-evil.example/path") -> dict:
    safe = classifier.sanitize_url_for_logging(url)
    return {
        "url": url,
        "safe_url": safe,
        "method": "GET",
        "ja3_hash": "",
        "user_id": "tester",
        "peer_ip": "127.0.0.1",
        "identity": _identity(),
        "classify_request": ClassifyRequest(url=url, method="GET"),
        "background_tasks": BackgroundTasks(),
        "_timing": None,
    }


def test_parse_cached_score_rejects_stale_generation() -> None:
    """Stale generation prefix is treated as a cache miss."""
    assert parse_cached_score("0:0.1", current_gen=1) is None
    assert parse_cached_score(format_cached_score(2, 0.05), current_gen=2) == 0.05
    assert parse_cached_score("0.1", current_gen=0) is None


@pytest.mark.asyncio
async def test_blocklist_add_bumps_generation_and_invalidates_cached_allow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Simulated blocklist add bumps policy generation so cached allow is not reused."""
    url = "https://cached-evil.example/path"
    fake = FakeRedis()
    fake.kv[get_tenant_key(f"cache:{threat_feed_hash(url)}")] = format_cached_score(0, 0.05)
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())

    allow_decision = await PolicyService.evaluate_cache(**_cache_kwargs(url=url))
    assert allow_decision.outcome == PolicyOutcome.ALLOW
    assert allow_decision.hit_type == "cache_allow"

    await invalidate_domain_cache_pattern("global", "cached-evil.example")

    stale_decision = await PolicyService.evaluate_cache(**_cache_kwargs(url=url))
    assert stale_decision.outcome == PolicyOutcome.UNKNOWN


@pytest.mark.asyncio
async def test_invalidate_domain_cache_pattern_increments_generation() -> None:
    """Policy generation counter increments on invalidation."""
    fake = FakeRedis()
    database_mod.redis_client = fake
    gen_key = get_tenant_key("swg:policy_generation", tenant_id="global")
    assert await fake.get(gen_key) is None

    await invalidate_domain_cache_pattern("global", "example.com")
    assert await fake.get(gen_key) == "1"

    await invalidate_domain_cache_pattern("global", "example.com")
    assert await fake.get(gen_key) == "2"
