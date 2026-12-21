"""BE-01 (broken hunt 2026-12-21): removing a wildcard must stop allowing its base.

``swg:active_wildcard_bases`` is what classify (``policy/repository.py``) and the edge snapshot
(``edge_policy/suffix_rules.py``) read. Before the fix, ``sync_active_wildcard_bases`` only
SADDed and returned early when no wildcard was left, so a removed or expired wildcard kept its
base, and the site and every subdomain stayed allowed for good.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import admin_wildcards, config, database, rule_expiry
from sidecar.app.auth import Identity, get_tenant_key
from sidecar.app.edge_policy import suffix_rules
from sidecar.app.models import DomainRequest
from sidecar.app.policy import repository
from sidecar.tests.conftest import FakeRedis

T = "global"
AW = get_tenant_key("swg:active_wildcards", tenant_id=T)
AB = get_tenant_key("swg:active_wildcard_bases", tenant_id=T)
WM = get_tenant_key("swg:wildcard_meta", tenant_id=T)
GEN = get_tenant_key("swg:policy_generation", tenant_id=T)


@pytest.fixture
def r(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    fake = FakeRedis()
    monkeypatch.setattr(database, "redis_client", fake)
    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "EDGE_POLICY_ENABLED", False)
    monkeypatch.setattr(admin_wildcards, "_audit", AsyncMock())
    return fake


def _editor() -> Identity:
    return Identity(user_id="editor", tenant_id=T, claims={}, roles=["admin", "policy_editor"])


async def _seed(r: FakeRedis, *wildcards: str) -> None:
    now = datetime.now(timezone.utc).isoformat()
    for w in wildcards:
        await r.sadd(AW, w)
        await r.sadd(AB, w[2:] if w.startswith("*.") else w)
        await r.hset(WM, w, now)


async def _allowed(host: str) -> bool:
    return await repository.is_whitelisted(f"https://{host}/", tenant_id=T) is True


@pytest.mark.asyncio
async def test_remove_last_wildcard_deletes_the_base_and_classify_stops_allowing(r: FakeRedis) -> None:
    await _seed(r, "*.gone.example")
    assert await _allowed("cdn.gone.example")

    await admin_wildcards.wildcards_remove(DomainRequest(domain="*.gone.example"), _editor())

    assert AB not in r.sets, "no active wildcard left: the bases key must be deleted"
    assert not await _allowed("cdn.gone.example")
    assert "gone.example" not in await suffix_rules.load_tenant_wildcard_bases(T)
    assert int(r.kv.get(GEN, "0")) >= 1


@pytest.mark.asyncio
async def test_remove_one_of_several_keeps_only_the_others(r: FakeRedis) -> None:
    await _seed(r, "*.gone.example", "*.keep.example", "*.also.example")

    await admin_wildcards.wildcards_remove(DomainRequest(domain="*.gone.example"), _editor())

    assert r.sets[AB] == {"keep.example", "also.example"}
    assert not await _allowed("cdn.gone.example")
    assert await _allowed("cdn.keep.example")
    assert await _allowed("x.also.example")
    assert await suffix_rules.load_tenant_wildcard_bases(T) == {"keep.example", "also.example"}


@pytest.mark.asyncio
async def test_expired_appeal_wildcard_stops_allowing(r: FakeRedis) -> None:
    """Appeal approval (7 days) expires: the sweep removes it and the base goes with it."""
    await _seed(r, "*.temp.example")
    start = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    await rule_expiry.set_rule_expiry(T, "wildcard", "*.temp.example", start + rule_expiry.APPEAL_DEFAULT_EXPIRY)

    removed = await rule_expiry.sweep_expired_rules(now=start + rule_expiry.APPEAL_DEFAULT_EXPIRY + timedelta(minutes=1))

    assert any(x.get("kind") == "wildcard" and x.get("domain") == "*.temp.example" for x in removed)
    assert "*.temp.example" not in r.sets.get(AW, set())
    assert AB not in r.sets
    # The expiry entry is cleared too; without the base fix is_rule_active then says True.
    assert not await _allowed("www.temp.example")
    assert not await _allowed("a.b.temp.example")


@pytest.mark.asyncio
async def test_sync_replaces_stale_bases_and_reports_what_changed(r: FakeRedis) -> None:
    await _seed(r, "*.keep.example")
    await r.sadd(AB, "stale.example", "older.example")

    changed = await database.sync_active_wildcard_bases(tenant_id=T)

    assert r.sets[AB] == {"keep.example"}
    assert changed is not None
    assert set(changed.removed) == {"stale.example", "older.example"}
    assert set(changed.added) == set()


@pytest.mark.asyncio
async def test_sync_with_no_wildcards_deletes_a_stale_bases_key(r: FakeRedis) -> None:
    await r.sadd(AB, "stale.example")

    await database.sync_active_wildcard_bases(tenant_id=T)

    assert AB not in r.sets
    assert not await _allowed("www.stale.example")


@pytest.mark.asyncio
async def test_sync_retries_when_a_wildcard_is_added_meanwhile(r: FakeRedis, monkeypatch: pytest.MonkeyPatch) -> None:
    """WATCH: a writer that adds a wildcard between the read and the swap is not lost."""
    await _seed(r, "*.one.example")
    await r.sadd(AB, "stale.example")  # so this sync has to write
    real_smembers = r.smembers
    calls = {"n": 0}

    async def racing_smembers(key: str):
        out = await real_smembers(key)
        if key == AW and calls["n"] == 0:
            calls["n"] += 1
            await r.sadd(AW, "*.two.example")  # concurrent approve, after our read
        return out

    monkeypatch.setattr(r, "smembers", racing_smembers)

    await database.sync_active_wildcard_bases(tenant_id=T)

    assert r.sets[AB] == {"one.example", "two.example"}


@pytest.mark.asyncio
async def test_startup_sync_cleans_every_tenant_and_bumps_generation(r: FakeRedis) -> None:
    """Existing boxes hold stale bases from the bug: the start-up sync repairs every tenant."""
    await _seed(r, "*.keep.example")
    await r.sadd(AB, "stale.example")
    ab2 = get_tenant_key("swg:active_wildcard_bases", tenant_id="acme")
    await r.sadd(ab2, "stale-acme.example")

    await database.sync_all_active_wildcard_bases()

    assert r.sets[AB] == {"keep.example"}
    assert ab2 not in r.sets
    assert int(r.kv.get(GEN, "0")) >= 1
    assert int(r.kv.get(get_tenant_key("swg:policy_generation", tenant_id="acme"), "0")) >= 1


@pytest.mark.asyncio
async def test_learner_janitor_keeps_a_base_another_active_wildcard_still_needs(
    r: FakeRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Janitor removes a stale ``*.a.example``; ``a.example`` (same base) is still active."""
    from sidecar.app.workers import learner

    old = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
    fresh = datetime.now(timezone.utc).isoformat()
    await r.sadd(AW, "*.a.example", "a.example", "*.old.example")
    await r.sadd(AB, "a.example", "old.example")
    await r.hset(WM, "*.a.example", old)
    await r.hset(WM, "a.example", fresh)
    await r.hset(WM, "*.old.example", old)

    archived = MagicMock()
    archived.insert_one = AsyncMock()
    mongo = MagicMock()
    mongo.database = {"archived_wildcards": archived}
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(database, "background_leader", True)
    monkeypatch.setattr(database, "sleep_with_leader_check", AsyncMock(side_effect=[True, False]))

    await learner.janitor_task()

    assert r.sets[AW] == {"a.example"}
    assert r.sets[AB] == {"a.example"}
    assert not await _allowed("x.old.example")


@pytest.mark.asyncio
async def test_restore_rebuilds_bases_from_the_restored_wildcards(monkeypatch: pytest.MonkeyPatch) -> None:
    """A backup taken on a box with the bug carries stale bases: the restore must not bring them back."""
    from sidecar.app import backup_api
    from sidecar.tests.test_restore_atomic import RestoreRedis, SUPER

    rds = RestoreRedis()
    monkeypatch.setattr(database, "redis_client", rds)
    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)
    blob = {
        "tenant_id": "global",
        "whitelist": ["microsoft.com"],
        "blocklist": [],
        "overrides": {},
        "active_wildcards": ["*.tracker.example"],
        "active_wildcard_bases": ["tracker.example", "removed-long-ago.example"],
        "wildcard_meta": {"*.tracker.example": "2026-12-01T00:00:00+00:00"},
    }
    manifest = {"whitelist": 1, "blocklist": 0, "overrides": 0, "active_wildcards": 1,
                "active_wildcard_bases": 2, "wildcard_meta": 1}

    await backup_api._restore_redis_policies(blob, principal=SUPER, expected_counts=manifest)

    assert rds.data["tenant:global:swg:active_wildcard_bases"] == {"tracker.example"}


@pytest.mark.asyncio
async def test_restore_with_no_wildcards_leaves_no_bases(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import backup_api
    from sidecar.tests.test_restore_atomic import RestoreRedis, SUPER

    rds = RestoreRedis()
    monkeypatch.setattr(database, "redis_client", rds)
    monkeypatch.setattr(config, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", False)
    blob = {
        "tenant_id": "global",
        "whitelist": ["microsoft.com"],
        "blocklist": [],
        "overrides": {},
        "active_wildcards": [],
        "active_wildcard_bases": ["removed-long-ago.example"],
        "wildcard_meta": {},
    }

    await backup_api._restore_redis_policies(blob, principal=SUPER)

    assert "tenant:global:swg:active_wildcard_bases" not in rds.data
