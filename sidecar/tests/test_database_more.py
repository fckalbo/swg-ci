"""database.py: sync wildcards, bootstrap admin, leader helpers, tenant_collection."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import auth as auth_mod
from sidecar.app import database as db
from sidecar.app.redis_client import _parse_sentinel_hosts


def test_parse_sentinel_hosts() -> None:
    """Verify sentinel host list parsing."""
    assert _parse_sentinel_hosts("h1:26379,h2:26379") == [("h1", 26379), ("h2", 26379)]
    assert _parse_sentinel_hosts("redis-sentinel-1") == [("redis-sentinel-1", 26379)]
    assert _parse_sentinel_hosts("") == []


@pytest.mark.asyncio
async def test_sync_active_wildcard_bases_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """No wildcard and no base: nothing is written (BE-01: the bases key stays absent)."""
    from sidecar.tests.conftest import FakeRedis

    redis = FakeRedis()
    monkeypatch.setattr(db, "redis_client", redis)
    change = await db.sync_active_wildcard_bases(tenant_id="global")
    assert not change
    assert "tenant:global:swg:active_wildcard_bases" not in redis.sets


@pytest.mark.asyncio
async def test_sync_active_wildcard_bases_adds_bases(monkeypatch: pytest.MonkeyPatch) -> None:
    """Request-context tenant: ``*.a.com`` -> ``a.com``; a bare name is its own base."""
    from sidecar.tests.conftest import FakeRedis

    auth_mod.set_identity_context("global", "u")
    redis = FakeRedis()
    await redis.sadd("tenant:global:swg:active_wildcards", "*.a.com", "plain.org")
    monkeypatch.setattr(db, "redis_client", redis)
    change = await db.sync_active_wildcard_bases()
    assert redis.sets["tenant:global:swg:active_wildcard_bases"] == {"a.com", "plain.org"}
    assert change.added == {"a.com", "plain.org"}


@pytest.mark.asyncio
async def test_ensure_bootstrap_skips_when_users_exist(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify ensure bootstrap skips when users exist."""
    coll = MagicMock()
    coll.find_one = AsyncMock(return_value=None)
    coll.count_documents = AsyncMock(return_value=3)
    monkeypatch.setattr(db, "admin_users_collection", coll)
    await db.ensure_bootstrap_admin_user()
    coll.insert_one.assert_not_called()


@pytest.mark.asyncio
async def test_ensure_bootstrap_inserts_when_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify ensure bootstrap inserts when empty."""
    coll = MagicMock()
    coll.find_one = AsyncMock(return_value=None)
    coll.count_documents = AsyncMock(return_value=0)
    coll.insert_one = AsyncMock()
    monkeypatch.setattr(db, "admin_users_collection", coll)
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "ADMIN_USERNAME", "root")
    monkeypatch.setattr(config_mod, "ADMIN_PASSWORD_HASH", "hash")
    await db.ensure_bootstrap_admin_user()
    coll.insert_one.assert_called_once()


@pytest.mark.asyncio
async def test_release_background_leader_lock_swallow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify release background leader lock swallow."""
    monkeypatch.setattr(db, "background_leader_value", "pid-a")
    redis = MagicMock()
    redis.eval = AsyncMock(side_effect=OSError("redis down"))
    monkeypatch.setattr(db, "redis_client", redis)
    await db.release_background_leader_lock(swallow_errors=True)


@pytest.mark.asyncio
async def test_leader_renew_redis_tick_lost_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify leader renew redis tick lost lock."""
    monkeypatch.setattr(db, "background_leader_value", "me")
    redis = MagicMock()
    redis.eval = AsyncMock(return_value=0)
    monkeypatch.setattr(db, "redis_client", redis)
    assert await db._leader_renew_redis_tick() is False


@pytest.mark.asyncio
async def test_sleep_with_leader_check_returns_false_when_not_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify sleep with leader check returns false when not leader."""
    monkeypatch.setattr(db, "background_leader", False)

    async def instant_sleep(_s):
        return None

    monkeypatch.setattr("sidecar.app.database.asyncio.sleep", instant_sleep)
    assert await db.sleep_with_leader_check(10, check_interval_seconds=1) is False


def test_tenant_collection_naming(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify tenant collection naming."""
    auth_mod.set_identity_context("acme", "u")

    class FakeDB:
        def __getitem__(self, name: str) -> str:
            return f"resolved:{name}"

    class FakeRoot:
        database = FakeDB()

    monkeypatch.setattr(db, "mongo_collection", FakeRoot())
    assert db.tenant_collection("policies") == "resolved:tenant_acme_policies"
