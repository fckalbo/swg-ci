"""Blocklist fail-closed path when Redis circuit is open and local bulk load failed."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from sidecar.app import blocklist_local, classifier
from sidecar.app.policy.deps import set_classifier_facade
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.policy.service import PolicyService
from sidecar.circuit_breaker import CIRCUIT_OPEN
from sidecar.tests.test_policy_service import _base_kwargs


@pytest.fixture(autouse=True)
def _policy_jwt_keys(jwt_key_paths):
    yield


@pytest.fixture(autouse=True)
def _wire_classifier_facade() -> None:
    set_classifier_facade(classifier)


@pytest.fixture(autouse=True)
def _restore_local_blocklist():
    """These tests put a 'load failed' sentinel into the module-level local blocklist: clear it after,
    or every later test in the session sees a broken local blocklist."""
    yield
    blocklist_local._bulk.clear()
    blocklist_local._overlay.clear()


@pytest.fixture(autouse=True)
def _redis_blocklist_circuit_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """Policy reads Redis in one pipelined batch now (PolicyRedisBatch), not via is_blocklisted:
    simulate the open circuit there."""
    from sidecar.app.policy import repository

    async def _load(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        return repository.PolicyRedisBatch(domain_blocklisted=CIRCUIT_OPEN, threat_blocklisted=CIRCUIT_OPEN)

    monkeypatch.setattr(repository.PolicyRedisBatch, "load", classmethod(_load))
    yield


@pytest.mark.asyncio
async def test_redis_degraded_blocklist_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """When live Redis is required and circuit is open, tenant fail-closed blocks."""
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=CIRCUIT_OPEN))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(
        "sidecar.app.policy.tenant_config.get_tenant_fail_open",
        AsyncMock(return_value=False),
    )
    blocklist_local._bulk.clear()
    blocklist_local._overlay.clear()
    blocklist_local._bulk["global"] = frozenset({blocklist_local.BLOCKLIST_LOAD_FAILED_SENTINEL})

    decision = await PolicyService.evaluate_preamble(**_base_kwargs(url="https://evil.example/path"))

    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.hit_type == "redis_degraded_blocklist"


@pytest.mark.asyncio
async def test_redis_degraded_blocklist_fail_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """When live Redis is required and circuit is open, tenant fail-open allows."""
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=CIRCUIT_OPEN))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(
        "sidecar.app.policy.tenant_config.get_tenant_fail_open",
        AsyncMock(return_value=True),
    )
    blocklist_local._bulk.clear()
    blocklist_local._overlay.clear()
    blocklist_local._bulk["global"] = frozenset({blocklist_local.BLOCKLIST_LOAD_FAILED_SENTINEL})

    decision = await PolicyService.evaluate_preamble(**_base_kwargs(url="https://evil.example/path"))

    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.hit_type == "redis_degraded_blocklist"


@pytest.mark.asyncio
async def test_redis_degraded_blocklist_uses_local_when_not_required(monkeypatch: pytest.MonkeyPatch) -> None:
    """When local bulk is healthy, circuit-open falls back to in-memory blocklist."""
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=CIRCUIT_OPEN))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    blocklist_local._bulk.clear()
    blocklist_local._overlay.clear()
    blocklist_local._bulk["global"] = frozenset({"evil.example"})

    decision = await PolicyService.evaluate_preamble(**_base_kwargs(url="https://evil.example/path"))

    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.hit_type == "blocklist"
