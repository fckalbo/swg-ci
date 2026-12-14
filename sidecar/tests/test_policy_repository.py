"""Unit tests for policy.repository Redis/local lookups."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from sidecar import circuit_breaker
from sidecar.app import classifier
from sidecar.app import database as database_mod
from sidecar.app.auth import get_tenant_key
from sidecar.app.classifier_utils import normalize_threat_feed_url, threat_feed_hash
from sidecar.app.policy.repository import (
    PolicyRedisBatch,
    get_override,
    is_blocklisted,
    is_threat_feed_blocklisted,
    is_whitelisted,
)
from sidecar.tests.conftest import FakeRedis


async def _passthrough_redis_call(fn, *args, **kwargs):
    return await fn(*args, **kwargs)


@pytest.mark.asyncio
async def test_threat_feed_blocklisted_true(monkeypatch: pytest.MonkeyPatch) -> None:
    """Threat-feed key existence returns True."""
    url = "https://evil.example/phish"
    normalized = normalize_threat_feed_url(url)
    fake = FakeRedis()
    fake.kv[get_tenant_key(f"threat:{threat_feed_hash(normalized)}")] = "1"
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))
    assert await is_threat_feed_blocklisted(url) is True


@pytest.mark.asyncio
async def test_threat_feed_blocklisted_circuit_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """Threat-feed lookup propagates CIRCUIT_OPEN."""
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(
        classifier,
        "_redis_call",
        AsyncMock(return_value=circuit_breaker.CIRCUIT_OPEN),
    )
    result = await is_threat_feed_blocklisted("https://x.com")
    assert result is circuit_breaker.CIRCUIT_OPEN


@pytest.mark.asyncio
async def test_get_override_returns_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    """Override hash lookup returns stored verdict."""
    fake = FakeRedis()
    fake.hashes[get_tenant_key("swg:overrides")] = {"example.com": "block"}
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))
    assert await get_override("https://example.com/path") == "block"


@pytest.mark.asyncio
async def test_is_blocklisted_domain_in_set(monkeypatch: pytest.MonkeyPatch) -> None:
    """Domain blocklist membership returns True."""
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(
        "sidecar.app.policy.repository.is_threat_feed_blocklisted",
        AsyncMock(return_value=False),
    )
    fake = FakeRedis()
    fake.sets[get_tenant_key("swg:blocklist")] = {"bad.com"}
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))
    monkeypatch.setattr("sidecar.app.config.BLOCKLIST_LOCAL_ENABLED", False)
    monkeypatch.setattr("sidecar.app.config.WHITELIST_LOCAL_ENABLED", False)
    assert await is_blocklisted("https://bad.com/x") is True


@pytest.mark.asyncio
async def test_is_whitelisted_domain_in_set(monkeypatch: pytest.MonkeyPatch) -> None:
    """Whitelist set membership returns True."""
    fake = FakeRedis()
    fake.sets[get_tenant_key("swg:whitelist")] = {"good.com"}
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))
    monkeypatch.setattr("sidecar.app.config.WHITELIST_LOCAL_ENABLED", False)
    assert await is_whitelisted("https://good.com/x") is True


@pytest.mark.asyncio
async def test_is_blocklisted_falls_back_to_redis_when_local_load_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When local blocklist load failed, live Redis SISMEMBER is used."""
    from sidecar.app import blocklist_local

    monkeypatch.setattr(
        "sidecar.app.policy.repository.is_threat_feed_blocklisted",
        AsyncMock(return_value=False),
    )
    monkeypatch.setattr("sidecar.app.config.BLOCKLIST_LOCAL_ENABLED", True)
    blocklist_local._bulk.clear()
    blocklist_local._overlay.clear()
    blocklist_local._bulk["global"] = frozenset({blocklist_local.BLOCKLIST_LOAD_FAILED_SENTINEL})

    fake = FakeRedis()
    fake.sets[get_tenant_key("swg:blocklist")] = {"blocked.example"}
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))

    assert await is_blocklisted("https://blocked.example/path") is True
    assert await is_blocklisted("https://allowed.example/path") is False


@pytest.mark.asyncio
async def test_policy_redis_batch_block_and_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pipeline batch returns blocklist and override in one execute."""
    fake = FakeRedis()
    fake.sets[get_tenant_key("swg:blocklist")] = {"bad.com"}
    fake.hashes[get_tenant_key("swg:overrides")] = {"good.com": "allow"}
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))
    monkeypatch.setattr("sidecar.app.config.BLOCKLIST_LOCAL_ENABLED", False)
    monkeypatch.setattr("sidecar.app.config.WHITELIST_LOCAL_ENABLED", False)

    blocked = await PolicyRedisBatch.load("https://bad.com/x", tenant_id="global")
    assert blocked.domain_blocklisted is True

    allowed = await PolicyRedisBatch.load("https://good.com/x", tenant_id="global")
    assert allowed.override == "allow"
