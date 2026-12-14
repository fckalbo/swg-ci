"""Unit tests for in-memory whitelist replica."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import classifier
from sidecar.app import whitelist_local
from sidecar.app.auth import set_identity_context


@pytest.fixture(autouse=True)
def _reset_whitelist_local_state(monkeypatch):
    """Isolate module globals between tests."""
    whitelist_local._bulk.clear()
    whitelist_local._overlay.clear()
    whitelist_local._poll_tenants.clear()
    whitelist_local._tenant_init_locks.clear()
    whitelist_local._loaded_generation.clear()
    for t in list(whitelist_local._background_tasks):
        t.cancel()
    whitelist_local._background_tasks.clear()
    whitelist_local._pubsub_client = None
    yield
    whitelist_local._bulk.clear()
    whitelist_local._overlay.clear()
    whitelist_local._poll_tenants.clear()
    whitelist_local._tenant_init_locks.clear()
    whitelist_local._loaded_generation.clear()
    for t in list(whitelist_local._background_tasks):
        t.cancel()
    whitelist_local._background_tasks.clear()
    whitelist_local._pubsub_client = None


@pytest.mark.asyncio
async def test_is_domain_whitelisted_overlay_and_bulk(monkeypatch):
    """Verify is domain whitelisted overlay and bulk."""
    monkeypatch.setattr(whitelist_local.config, "WHITELIST_LOCAL_ENABLED", True)
    whitelist_local._bulk["global"] = frozenset({"seeded.com"})
    whitelist_local.note_local_add("global", "fresh.com")
    assert whitelist_local.is_domain_whitelisted("global", "fresh.com") is True
    assert whitelist_local.is_domain_whitelisted("global", "SEEDED.COM") is True
    assert whitelist_local.is_domain_whitelisted("global", "other.org") is False


@pytest.mark.asyncio
async def test_handle_pub_message_add_and_reload(monkeypatch):
    """Verify handle pub message add and reload."""
    monkeypatch.setattr(whitelist_local.config, "WHITELIST_LOCAL_ENABLED", True)
    whitelist_local._bulk["global"] = frozenset()

    async def fake_refresh(tid: str) -> None:
        whitelist_local._bulk[whitelist_local._norm_tenant(tid)] = frozenset({"r1.com", "r2.com"})
        whitelist_local._overlay.pop(whitelist_local._norm_tenant(tid), None)

    monkeypatch.setattr(whitelist_local, "refresh_tenant_from_redis", fake_refresh)

    await whitelist_local._handle_pub_message(json.dumps({"v": 1, "op": "add", "tenant_id": "global", "domain": "x.com"}))
    assert whitelist_local.is_domain_whitelisted("global", "x.com") is True

    await whitelist_local._handle_pub_message(json.dumps({"v": 1, "op": "reload", "tenant_id": "global"}))
    assert whitelist_local.is_domain_whitelisted("global", "r1.com") is True
    assert whitelist_local.is_domain_whitelisted("global", "x.com") is False


@pytest.mark.asyncio
async def test_ensure_tenant_loaded_uses_redis_sscan(monkeypatch):
    """Verify ensure tenant loaded uses redis SSCAN."""
    from sidecar.app import database as database_mod
    from sidecar.app import policy_set_scan

    monkeypatch.setattr(whitelist_local.config, "WHITELIST_LOCAL_ENABLED", True)
    r = MagicMock()

    async def fake_sscan(key, cursor=0, count=1000):
        return (0, {"a.com", "B.ORG"})

    async def fake_get(_key):
        return None  # generation unset → 0

    r.sscan = AsyncMock(side_effect=fake_sscan)
    r.get = AsyncMock(side_effect=fake_get)
    monkeypatch.setattr(whitelist_local.database, "redis_client", r)
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(policy_set_scan.database, "redis_client", r)

    await whitelist_local.ensure_tenant_loaded("acme")
    assert whitelist_local.is_domain_whitelisted("acme", "a.com") is True
    assert whitelist_local.is_domain_whitelisted("acme", "b.org") is True
    r.sscan.assert_awaited()


@pytest.mark.asyncio
async def test_classifier_is_whitelisted_local_path(monkeypatch):
    """Verify classifier is whitelisted local path."""
    monkeypatch.setattr(classifier.config, "WHITELIST_LOCAL_ENABLED", True)
    set_identity_context("global", "u1")

    async def fake_ensure(tid: str) -> None:
        whitelist_local._bulk["global"] = frozenset({"youtube.com"})

    monkeypatch.setattr(whitelist_local, "ensure_tenant_loaded", fake_ensure)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=AssertionError("should not call Redis for whitelist hit")))

    assert await classifier.is_whitelisted("https://youtube.com/watch?v=1") is True
